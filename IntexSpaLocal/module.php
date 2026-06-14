<?php

/**
 * IntexSpaLocal – IP-Symcon Modul
 *
 * Steuert Intex PureSpa Whirlpools (Tuya, ab 2024) DIREKT und LOKAL – komplett
 * lokal, ohne Bridge und ohne Zusatzdienste. Das komplette Tuya-3.5-Protokoll
 * (AES-GCM + Session-Key-Handshake) ist hier in reinem PHP nachgebaut.
 *
 * ECHTZEIT: Das Modul hält über einen internen Client-Socket EINE ständige
 * Verbindung zum Spa offen. Der Spa pusht jede Änderung sofort (auch aus der
 * Intex-App oder von den Tasten). Ein Heartbeat hält die Verbindung am Leben,
 * ein langsamer Komplett-Abgleich dient als Sicherheitsnetz.
 *
 * Es genügt, die lokale IP des Spa einzutragen (Device-ID/Local-Key vorbelegt
 * bzw. per Tuya-Cloud-Knopf abrufbar). Der Client-Socket wird automatisch
 * angelegt und konfiguriert.
 *
 * Autor: tomson9183
 * Version: 1.2.6
 */

declare(strict_types=1);

class IntexSpaLocal extends IPSModuleStrict
{
    // ── IP-Symcon I/O-GUIDs (Client Socket) ──────────────────────────────────
    private const GUID_CLIENT_SOCKET = '{3CFF0FD9-E306-41DB-9B5A-9D06D38576C3}'; // Modul Client Socket
    private const GUID_CS_TX         = '{79827379-F36E-4ADA-8A95-5F8D1DC92FA9}'; // an Socket senden
    // (Empfang kommt mit DataID {018EF6B5-...}; wir lesen einfach data->Buffer.)

    // ── Tuya-Protokoll (Version 3.5, Prefix 0x00006699) ──────────────────────
    private const TUYA_PORT       = 6668;
    private const PREFIX_6699     = 0x00006699;
    private const PREFIX_6699_BIN = "\x00\x00\x66\x99";
    private const SUFFIX_6699_BIN = "\x00\x00\x99\x66";
    // Commands
    private const SESS_KEY_NEG_START  = 3;
    private const SESS_KEY_NEG_RESP   = 4;
    private const SESS_KEY_NEG_FINISH = 5;
    private const HEART_BEAT          = 9;
    private const DP_QUERY            = 10;
    private const CONTROL_NEW         = 13;
    private const DP_QUERY_NEW        = 16;
    private const LOCAL_NONCE = '0123456789abcdef'; // wie tinytuya

    // Heartbeat-/Abgleich-Intervalle (ms)
    private const KEEPALIVE_MS = 12000;

    // So lange gilt ein gerade geschalteter Wert als Wahrheit, bis ihn das
    // Gerät bestätigt (schützt gegen die nachhinkende Tuya-Vollabfrage). Sek.
    private const CMD_GRACE = 90;

    // Schalt-Ident -> Tuya-Datenpunkt (DP)
    private const DP_MAP = [
        'Power'     => '104',
        'Heater'    => '108',
        'Filter'    => '106',
        'Bubbles'   => '107',
        'Jets'      => '105',
        'Sanitizer' => '103',
    ];
    private const DP_TARGET  = '109'; // Soll-Temperatur (°F)
    private const DP_CURRENT = '110'; // Ist-Temperatur (°F)
    private const DP_HEATING = '117'; // Heizstatus enum off/heat (nur lesen)

    // ── Lebenszyklus ─────────────────────────────────────────────────────────

    public function Create(): void
    {
        parent::Create();

        // Verbindungsdaten: IP + Local Key eintragen. Die Device-ID wird nur
        // für den optionalen Tuya-Cloud-Abruf benötigt (nicht für die lokale Steuerung).
        $this->RegisterPropertyString('SpaIP', '192.168.178.112');
        $this->RegisterPropertyString('SpaDeviceID', '');
        $this->RegisterPropertyString('SpaLocalKey', '');
        $this->RegisterPropertyInteger('ResyncInterval', 30); // Sicherheits-Komplettabgleich (s)

        // Tuya-Cloud (optional – nur zum automatischen Key-Abruf)
        $this->RegisterPropertyString('CloudAccessID', '');
        $this->RegisterPropertyString('CloudAccessSecret', '');
        $this->RegisterPropertyString('CloudRegion', 'eu');

        // Energie-Manager
        $this->RegisterPropertyBoolean('EnableEnergyManager', true);
        $this->RegisterPropertyInteger('ManualPushScriptID', 0);
        $this->RegisterPropertyInteger('ManualOverrideResumeHours', 0);

        // Statusvariablen
        $this->RegisterVariableBoolean('Power', 'Gerät Ein/Aus', '~Switch', 10);
        $this->EnableAction('Power');
        $this->RegisterVariableBoolean('Heater', 'Heizung', '~Switch', 20);
        $this->EnableAction('Heater');
        $this->RegisterVariableBoolean('Filter', 'Filterpumpe', '~Switch', 30);
        $this->EnableAction('Filter');
        $this->RegisterVariableBoolean('Bubbles', 'Luftsprudler', '~Switch', 40);
        $this->EnableAction('Bubbles');
        $this->RegisterVariableBoolean('Jets', 'Jets', '~Switch', 50);
        $this->EnableAction('Jets');
        $this->RegisterVariableBoolean('Sanitizer', 'Hygienisierung', '~Switch', 60);
        $this->EnableAction('Sanitizer');
        $this->RegisterVariableBoolean('Heating', 'Heizt gerade', '~Switch', 65);

        $this->RegisterVariableFloat('CurrentTemperature', 'Ist-Temperatur', 'ISPA.Temperature', 70);
        $this->RegisterVariableInteger('TargetTemperature', 'Soll-Temperatur', 'ISPA.TargetTemp', 80);
        $this->EnableAction('TargetTemperature');

        $this->RegisterVariableBoolean('Connected', 'Verbunden', '~Switch', 90);

        // Energie-Manager-Anbindung
        $this->RegisterVariableBoolean('EMSwitch', 'PV-Heizung (Energie Manager)', '~Switch', 100);
        $this->EnableAction('EMSwitch');
        $this->RegisterVariableBoolean('AutomatikActive', 'PV-Automatik freigegeben', '~Switch', 105);
        $this->EnableAction('AutomatikActive');

        // Zeitplan (als JSON-String)
        $this->RegisterVariableString('Schedule', 'Zeitplan (intern)', '', 120);

        // Timer
        $this->RegisterTimer('KeepAlive', 0, 'ISPL_KeepAlive($_IPS[\'TARGET\']);');
        $this->RegisterTimer('Resync', 0, 'ISPL_Poll($_IPS[\'TARGET\']);');
        $this->RegisterTimer('ScheduleTimer', 60000, 'ISPL_CheckSchedule($_IPS[\'TARGET\']);');

        // Die persistente Verbindung läuft über einen Client-Socket als Eltern-I/O.
        // Welcher Parent kompatibel ist, deklariert GetCompatibleParents() (s.u.) –
        // RequireParent gibt es in IPSModuleStrict (ab Symcon 7.0) nicht mehr.

        $this->SetVisualizationType(1);
    }

    /**
     * Deklariert den Client-Socket als benötigten Eltern-I/O (Symcon 7.0+).
     * "require" sorgt dafür, dass ein eigener, dedizierter Socket angelegt wird.
     */
    public function GetCompatibleParents(): string
    {
        return json_encode([
            'type'      => 'require',
            'moduleIDs' => [self::GUID_CLIENT_SOCKET],
        ]);
    }

    public function ApplyChanges(): void
    {
        parent::ApplyChanges();

        $this->CreateProfiles();
        $this->ApplyProfile('CurrentTemperature', 'ISPA.Temperature');
        $this->ApplyProfile('TargetTemperature', 'ISPA.TargetTemp');

        IPS_SetHidden($this->GetIDForIdent('Schedule'), true);

        // Standard-Anzeigenamen der Instanz setzen (nur solange unverändert –
        // eigene Umbenennungen bleiben erhalten).
        if (IPS_GetName($this->InstanceID) === 'IntexSpaLocal') {
            IPS_SetName($this->InstanceID, 'Intex SPA local');
        }

        if ($this->GetBuffer('Initialized') !== '1') {
            $this->SetValue('AutomatikActive', true);
            $this->SetBuffer('Initialized', '1');
        }

        IPS_SetHidden($this->GetIDForIdent('EMSwitch'), true);
        IPS_SetHidden($this->GetIDForIdent('AutomatikActive'), true);

        // Verbindungszustand zurücksetzen
        $this->SetBuffer('IoState', 'idle');
        $this->SetBuffer('SessKeyHex', '');
        $this->SetBuffer('RxBuf', '');
        $this->SetBuffer('Seqno', '1');

        $ip = trim($this->ReadPropertyString('SpaIP'));
        $key = $this->ReadPropertyString('SpaLocalKey');
        $ok = ($ip !== '' && strlen($key) === 16);

        // Eltern-Socket (Host/Port/Open) konfigurieren – nur bei Änderung
        $this->configureParent($ip, $ok);

        // Auf Statusänderungen des Eltern-Sockets reagieren (Verbindung auf/zu)
        $this->registerParentMessage();

        // Timer
        $resync = max(5, $this->ReadPropertyInteger('ResyncInterval'));
        $this->SetTimerInterval('KeepAlive', $ok ? self::KEEPALIVE_MS : 0);
        $this->SetTimerInterval('Resync', $ok ? $resync * 1000 : 0);

        if (!$ok) {
            $this->SetValue('Connected', false);
            $this->setStatusGuarded(201); // IP/Key fehlt
        } else {
            $this->setStatusGuarded(104); // bis die Verbindung steht
            // Falls der Socket schon aktiv ist, sofort die Aushandlung starten
            if ($this->HasActiveParent()) {
                $this->startHandshake();
            }
        }

        $this->UpdateVisualization();
    }

    private function ApplyProfile(string $ident, string $profile): void
    {
        $vid = @$this->GetIDForIdent($ident);
        if ($vid && IPS_VariableProfileExists($profile)) {
            $var = IPS_GetVariable($vid);
            if (($var['VariableCustomProfile'] ?? '') === '' && ($var['VariableProfile'] ?? '') !== $profile) {
                IPS_SetVariableCustomProfile($vid, $profile);
            }
        }
    }

    // ── Eltern-Socket (Client Socket) verwalten ───────────────────────────────

    private function getParentID(): int
    {
        $inst = @IPS_GetInstance($this->InstanceID);
        return $inst ? (int)$inst['ConnectionID'] : 0;
    }

    /** Setzt Host/Port/Open am Client-Socket – nur wenn sich etwas ändert. */
    private function configureParent(string $ip, bool $open): void
    {
        $pid = $this->getParentID();
        if ($pid <= 0) {
            return;
        }
        $curHost = (string)@IPS_GetProperty($pid, 'Host');
        $curPort = (int)@IPS_GetProperty($pid, 'Port');
        $curOpen = (bool)@IPS_GetProperty($pid, 'Open');
        if ($curHost !== $ip || $curPort !== self::TUYA_PORT || $curOpen !== $open) {
            @IPS_SetProperty($pid, 'Host', $ip);
            @IPS_SetProperty($pid, 'Port', self::TUYA_PORT);
            @IPS_SetProperty($pid, 'Open', $open);
            @IPS_ApplyChanges($pid);
        }
    }

    /** Auf IM_CHANGESTATUS des Eltern-Sockets lauschen (Verbindung auf/zu). */
    private function registerParentMessage(): void
    {
        foreach ($this->GetMessageList() as $sid => $messages) {
            foreach ($messages as $m) {
                if ($m === IM_CHANGESTATUS) {
                    $this->UnregisterMessage($sid, IM_CHANGESTATUS);
                }
            }
        }
        $pid = $this->getParentID();
        if ($pid > 0) {
            $this->RegisterMessage($pid, IM_CHANGESTATUS);
        }
    }

    public function MessageSink(int $TimeStamp, int $SenderID, int $Message, array $Data): void
    {
        if ($Message === IM_CHANGESTATUS && $SenderID === $this->getParentID()) {
            $newStatus = (int)($Data[0] ?? 0);
            if ($newStatus === IS_ACTIVE) {
                // Socket verbunden -> Session aushandeln
                $this->startHandshake();
            } else {
                // Socket getrennt -> alles zurücksetzen (KeepAlive baut neu auf)
                $this->SetBuffer('IoState', 'idle');
                $this->SetBuffer('SessKeyHex', '');
                $this->SetBuffer('RxBuf', '');
                $this->SetValueIfChanged('Connected', false);
                $this->setStatusGuarded(104);
                $this->UpdateVisualization();
            }
        }
    }

    // ── Aktionen (Kachel / Visu / EnableAction) ───────────────────────────────

    public function RequestAction(string $ident, mixed $value): void
    {
        switch ($ident) {
            case 'Filter':
            case 'Bubbles':
            case 'Jets':
            case 'Sanitizer':
                $on = (bool)$value;
                $this->sendSet(self::DP_MAP[$ident], $on);
                $this->SetValue($ident, $on);
                $this->markGrace($ident);
                break;

            case 'Power':
                $on = (bool)$value;
                $this->sendSet(self::DP_MAP['Power'], $on);
                $this->SetValue('Power', $on);
                $this->markGrace('Power');
                if (!$on) {
                    $this->SetValue('Heater', false);
                    $this->markGrace('Heater');
                    $this->SetValue('AutomatikActive', true);
                    $this->SetBuffer('EMOffNotified', '0');
                }
                break;

            case 'Heater':
                $on = (bool)$value;
                $this->sendSet(self::DP_MAP['Heater'], $on);
                $this->SetValue('Heater', $on);
                $this->markGrace('Heater');
                $this->SetValue('EMSwitch', $on);
                $this->SetValue('AutomatikActive', !$on);
                $this->SetBuffer('EMOffNotified', '0');
                break;

            case 'EMSwitch':
                $on = (bool)$value;
                if ($on) {
                    $this->SwitchPVHeating(true);
                } elseif (!$this->GetValue('AutomatikActive') && $this->GetValue('Heater')) {
                    $this->SetValue('EMSwitch', false);
                    if ($this->GetBuffer('EMOffNotified') !== '1') {
                        $this->notifyManual('Du heizt manuell – der Energie Manager würde die Heizung jetzt ausschalten (kein PV-Überschuss). Bitte denk daran, sie selbst auszuschalten.');
                        $this->SetBuffer('EMOffNotified', '1');
                    }
                } else {
                    $this->SwitchPVHeating(false);
                }
                break;

            case 'AutomatikActive':
                $this->SetValue('AutomatikActive', (bool)$value);
                if ((bool)$value) {
                    $this->SetBuffer('ManualSince', '0');
                    $this->SetBuffer('EMOffNotified', '0');
                }
                break;

            case 'TargetTemperature':
                $t = max(20, min(40, (int)$value));
                $this->sendSet(self::DP_TARGET, $this->cToF($t));
                $this->SetValue('TargetTemperature', $t);
                $this->markGrace('TargetTemperature');
                break;

            case 'Schedule':
                $this->SaveSchedule((string)$value);
                break;
        }
        $this->UpdateVisualization();
    }

    // ── Energie-Manager-Anbindung ─────────────────────────────────────────────

    private function SwitchPVHeating(bool $on): void
    {
        if ($on) {
            if (!$this->GetValue('Power')) {
                $this->sendSet(self::DP_MAP['Power'], true);
                $this->SetValue('Power', true);
                $this->markGrace('Power');
                IPS_Sleep(2500);
            }
            $this->sendSet(self::DP_MAP['Heater'], true);
            $this->SetValue('Heater', true);
            $this->markGrace('Heater');
        } else {
            $this->sendSet(self::DP_MAP['Heater'], false);
            $this->SetValue('Heater', false);
            $this->markGrace('Heater');
            $otherActive = $this->GetValue('Jets')
                || $this->GetValue('Bubbles')
                || $this->GetValue('Sanitizer');
            if (!$otherActive) {
                $this->sendSet(self::DP_MAP['Power'], false);
                $this->SetValue('Power', false);
                $this->markGrace('Power');
            }
        }
        $this->SetValue('EMSwitch', $on);
    }

    private function notifyManual(string $text): void
    {
        $this->LogMessage($text, KL_NOTIFY);
        $sid = $this->ReadPropertyInteger('ManualPushScriptID');
        if ($sid > 0 && @IPS_ScriptExists($sid)) {
            @IPS_RunScriptEx($sid, ['Titel' => 'Intex Spa', 'Text' => $text]);
        }
    }

    private function AutoResumeAutomatik(): void
    {
        if (!$this->ReadPropertyBoolean('EnableEnergyManager')) {
            return;
        }
        $hours = $this->ReadPropertyInteger('ManualOverrideResumeHours');
        if ($hours <= 0 || $this->GetValue('AutomatikActive')) {
            return;
        }
        $since = (int)$this->GetBuffer('ManualSince');
        if ($since > 0 && (time() - $since) >= $hours * 3600) {
            $this->SetValue('AutomatikActive', true);
            $this->SetBuffer('ManualSince', '0');
            $this->LogMessage('PV-Automatik nach ' . $hours . ' h automatisch wieder freigegeben.', KL_NOTIFY);
        }
    }

    // ── Zeitplan ──────────────────────────────────────────────────────────────

    private function SaveSchedule(string $json): void
    {
        $arr = json_decode($json, true);
        if (!is_array($arr)) {
            $arr = [];
        }
        $this->SetValue('Schedule', json_encode($arr));
    }

    public function CheckSchedule(): void
    {
        $this->AutoResumeAutomatik();

        $entries = json_decode($this->GetValue('Schedule'), true);
        if (!is_array($entries)) {
            return;
        }

        $now = time();
        $hm = date('H:i', $now);
        $weekday = (int)date('N', $now) - 1; // 0=Mo .. 6=So

        foreach ($entries as $e) {
            if (empty($e['enabled'])) {
                continue;
            }
            if (($e['time'] ?? '') !== $hm) {
                continue;
            }
            $days = $e['days'] ?? [];
            if (!in_array($weekday, $days, true)) {
                continue;
            }
            $fireKey = 'fired_' . ($e['id'] ?? md5(json_encode($e)));
            $stamp = date('Y-m-d H:i', $now);
            if ($this->GetBuffer($fireKey) === $stamp) {
                continue;
            }
            $this->SetBuffer($fireKey, $stamp);
            $this->ExecuteScheduleAction($e);
        }
    }

    private function ExecuteScheduleAction(array $e): void
    {
        $action = $e['action'] ?? '';
        $value = $e['value'] ?? null;

        if ($action === 'target') {
            $t = max(20, min(40, (int)$value));
            $this->RequestAction('TargetTemperature', $t);
            $this->LogMessage("Zeitplan: Soll-Temperatur auf {$t} °C", KL_NOTIFY);
        } elseif (in_array($action, ['heater', 'filter', 'bubbles', 'jets', 'sanitizer'], true)) {
            $ident = ucfirst($action);
            $on = (bool)$value;
            if ($ident === 'Heater') {
                $this->SwitchPVHeating($on);
            } else {
                $this->RequestAction($ident, $on);
            }
            $this->LogMessage("Zeitplan: {$ident} -> " . ($on ? 'EIN' : 'AUS'), KL_NOTIFY);
        }
    }

    // ── Verbindungs-Lebenszyklus / Timer ──────────────────────────────────────

    /** KeepAlive-Timer: Verbindung am Leben halten bzw. (neu) aushandeln. */
    public function KeepAlive(): void
    {
        if (!$this->HasActiveParent()) {
            // Socket nicht verbunden -> der Client-Socket baut selbst neu auf.
            return;
        }
        if ($this->GetBuffer('IoState') === 'ready') {
            // Heartbeat senden, damit das Gerät weiter pusht und die Verbindung steht
            $this->frameSend($this->sessionKey(), self::HEART_BEAT, '');
        } else {
            // Verbunden, aber (noch) keine Session -> aushandeln
            $this->startHandshake();
        }
    }

    /** Resync-Timer / Knopf „Status jetzt abrufen": Komplett-Status anfordern. */
    public function Poll(): void
    {
        if ($this->GetBuffer('IoState') === 'ready') {
            $this->frameSend($this->sessionKey(), self::DP_QUERY_NEW, '{}');
        } elseif ($this->HasActiveParent()) {
            $this->startHandshake();
        }
    }

    /** Startet den Tuya-3.5-Session-Handshake (sendet NEG_START). */
    private function startHandshake(): void
    {
        $ip = trim($this->ReadPropertyString('SpaIP'));
        $key = $this->ReadPropertyString('SpaLocalKey');
        if ($ip === '' || strlen($key) !== 16 || !$this->HasActiveParent()) {
            return;
        }
        $this->SetBuffer('IoState', 'negotiating');
        $this->SetBuffer('SessKeyHex', '');
        $this->SetBuffer('RxBuf', '');
        $this->SetBuffer('Seqno', '1');
        // NEG_START mit dem echten Local Key, Payload = local_nonce
        $this->frameSend($key, self::SESS_KEY_NEG_START, self::LOCAL_NONCE);
        $this->SendDebug('Handshake', 'NEG_START gesendet', 0);
    }

    // ── Empfang vom Client-Socket (asynchron) ─────────────────────────────────

    public function ReceiveData(string $JSONString): string
    {
        $data = json_decode($JSONString);
        if (!isset($data->Buffer)) {
            return '';
        }
        $bytes = $this->ioDecode($data->Buffer);
        if ($bytes === '') {
            return '';
        }
        $this->SetBuffer('LastRX', bin2hex($bytes));
        $this->SendDebug('RX-raw', bin2hex($bytes), 0);
        $this->SetBuffer('RxBuf', $this->GetBuffer('RxBuf') . bin2hex($bytes));
        $this->processRx();
        return '';
    }

    /** Zerlegt den Empfangspuffer in vollständige 6699-Frames. */
    private function processRx(): void
    {
        $buf = @hex2bin($this->GetBuffer('RxBuf'));
        if ($buf === false) {
            $buf = '';
        }

        while (strlen($buf) >= 4) {
            // Auf den Prefix synchronisieren
            if (substr($buf, 0, 4) !== self::PREFIX_6699_BIN) {
                $pos = strpos($buf, self::PREFIX_6699_BIN, 1);
                if ($pos === false) {
                    // letzte (max.) 3 Bytes behalten (Prefix könnte geteilt sein)
                    $buf = substr($buf, max(0, strlen($buf) - 3));
                    break;
                }
                $buf = substr($buf, $pos);
                continue;
            }
            if (strlen($buf) < 18) {
                break; // Header noch unvollständig
            }
            $msglen = unpack('N', substr($buf, 14, 4))[1];
            if ($msglen < 28 || $msglen > 65535) {
                $buf = substr($buf, 4); // unplausibel -> weiter synchronisieren
                continue;
            }
            $total = 18 + $msglen + 4;
            if (strlen($buf) < $total) {
                break; // Frame noch nicht komplett
            }
            $frame = substr($buf, 0, $total);
            $buf = substr($buf, $total);
            $this->handleFrame($frame);
        }

        $this->SetBuffer('RxBuf', bin2hex($buf));
    }

    /** Entschlüsselt und verarbeitet einen vollständigen Frame. */
    private function handleFrame(string $frame): void
    {
        $cmd    = unpack('N', substr($frame, 10, 4))[1];
        $msglen = unpack('N', substr($frame, 14, 4))[1];
        $data2  = substr($frame, 18, $msglen);
        if (strlen($data2) !== $msglen || $msglen < 28) {
            return;
        }
        $iv  = substr($data2, 0, 12);
        $tag = substr($data2, $msglen - 16, 16);
        $ct  = substr($data2, 12, $msglen - 28);
        $aad = substr($frame, 4, 14);

        $state = $this->GetBuffer('IoState');
        // NEG_RESP ist mit dem echten Local Key verschlüsselt, alles andere
        // (im Zustand "ready") mit dem Session-Key.
        $key = ($state === 'ready') ? $this->sessionKey() : $this->ReadPropertyString('SpaLocalKey');
        $plain = $this->gcmDecrypt($key, $ct, $iv, $aad, $tag);
        if ($plain === null) {
            $this->SendDebug('handleFrame', 'Entschlüsselung fehlgeschlagen (cmd=' . $cmd . ', state=' . $state . ')', 0);
            return;
        }
        $this->SendDebug('RX', 'cmd=' . $cmd . ' payload=' . $plain, 0);

        if ($state === 'negotiating') {
            if ($cmd === self::SESS_KEY_NEG_RESP) {
                $this->finishHandshake($plain);
            }
            return;
        }

        // Zustand "ready": Datenpunkte übernehmen
        $dps = $this->extractDps($plain);
        if ($dps !== null) {
            $this->SetBuffer('LastDps', json_encode($dps));
            // Kleiner Teil-Datensatz = Geräte-Push -> sofort übernehmen.
            $this->ApplyDps($dps, count($dps) <= 4);
            $this->UpdateVisualization();
        }
    }

    /** Schließt den Handshake ab: prüft HMAC, leitet den Session-Key ab. */
    private function finishHandshake(string $payload): void
    {
        $realKey = $this->ReadPropertyString('SpaLocalKey');
        if (strlen($payload) < 48) {
            $this->SendDebug('Handshake', 'NEG_RESP zu kurz', 0);
            return;
        }
        // Das Gerät stellt der Antwort einen 4-Byte-Retcode voran. Die LETZTEN
        // 48 Bytes sind immer remote_nonce(16) + HMAC(32) – egal ob Vorspann da ist.
        $nh = substr($payload, -48);
        $remoteNonce = substr($nh, 0, 16);
        $hmacCheck = hash_hmac('sha256', self::LOCAL_NONCE, $realKey, true);
        if (!hash_equals($hmacCheck, substr($nh, 16, 32))) {
            $this->SendDebug('Handshake', 'HMAC-Prüfung fehlgeschlagen (falscher Local Key?)', 0);
            $this->SetBuffer('IoState', 'idle');
            return;
        }
        // NEG_FINISH: HMAC(remote_nonce)
        $this->frameSend($realKey, self::SESS_KEY_NEG_FINISH, hash_hmac('sha256', $remoteNonce, $realKey, true));

        // Session-Key ableiten: k = local XOR remote; GCM(k, iv=local[:12])[0:16]
        $k = self::LOCAL_NONCE ^ $remoteNonce;
        $iv = substr(self::LOCAL_NONCE, 0, 12);
        $ct = $this->gcmEncrypt($realKey, $k, $iv, '', $tag);
        $sessionKey = substr($ct, 0, 16);

        $this->SetBuffer('SessKeyHex', bin2hex($sessionKey));
        $this->SetBuffer('IoState', 'ready');
        $this->SetValueIfChanged('Connected', true);
        $this->setStatusGuarded(102);
        $this->SendDebug('Handshake', 'Session-Key OK -> bereit', 0);

        // Sofort den vollständigen Status anfordern
        $this->frameSend($sessionKey, self::DP_QUERY_NEW, '{}');
    }

    private function sessionKey(): string
    {
        return (string)@hex2bin($this->GetBuffer('SessKeyHex'));
    }

    // ── Befehle senden ────────────────────────────────────────────────────────

    /** Schaltet genau einen Datenpunkt (bool an/aus, oder int z.B. °F). */
    private function sendSet(string $dp, mixed $value): void
    {
        // Entprellung: identischen Befehl nicht mehrfach in <1.5 s senden
        $key = 'lastcmd_' . $dp;
        $sig = is_bool($value) ? ($value ? '1' : '0') : (string)$value;
        $prev = $this->GetBuffer($key);
        $nowMs = (int)round(microtime(true) * 1000);
        if ($prev !== '') {
            $parts = explode('|', $prev);
            if (($parts[0] ?? '') === $sig && ($nowMs - (int)($parts[1] ?? 0)) < 1500) {
                return;
            }
        }
        $this->SetBuffer($key, $sig . '|' . $nowMs);

        if ($this->GetBuffer('IoState') !== 'ready') {
            $this->SendDebug('sendSet', 'noch keine Session – versuche Verbindung', 0);
            if ($this->HasActiveParent()) {
                $this->startHandshake();
            }
            // Wert wurde lokal gesetzt + Grace; nächster Push/Resync gleicht ab.
            return;
        }

        $payload = json_encode([
            'protocol' => 5,
            't'        => time(),
            'data'     => ['dps' => [$dp => $value]],
        ]);
        $this->frameSend($this->sessionKey(), self::CONTROL_NEW, $payload);
    }

    /** Baut einen 6699-Frame und schickt ihn an den Client-Socket. */
    private function frameSend(string $key, int $cmd, string $plaintext): void
    {
        if ($key === '') {
            return;
        }
        $seqno = $this->nextSeq();
        $iv = random_bytes(12);
        $msglen = strlen($plaintext) + 28; // iv(12) + tag(16) + plaintext
        $header = pack('N', self::PREFIX_6699) . pack('n', 0)
                . pack('N', $seqno) . pack('N', $cmd) . pack('N', $msglen);
        $aad = substr($header, 4); // 14 Byte
        $ct = $this->gcmEncrypt($key, $plaintext, $iv, $aad, $tag);
        $frame = $header . $iv . $ct . $tag . self::SUFFIX_6699_BIN;

        $buffer = $this->ioEncode($frame);
        $this->SetBuffer('LastTX', 'cmd=' . $cmd . ' (' . strlen($frame) . 'B) ' . bin2hex($frame));
        $this->SetBuffer('LastTXBuf', bin2hex($buffer));
        $this->SendDebug('TX', 'cmd=' . $cmd . ' frame=' . bin2hex($frame), 0);
        $this->SendDataToParent(json_encode([
            'DataID' => self::GUID_CS_TX,
            'Buffer' => $buffer,
        ]));
    }

    private function nextSeq(): int
    {
        $n = (int)$this->GetBuffer('Seqno');
        if ($n < 1) {
            $n = 1;
        }
        $this->SetBuffer('Seqno', (string)($n + 1));
        return $n;
    }

    // ── DPS-Auswertung ────────────────────────────────────────────────────────

    /** Sucht das dps-Objekt robust im (evtl. verschachtelten) Antwort-JSON. */
    private function extractDps(string $json): ?array
    {
        // Antworten haben evtl. einen 4-Byte-Retcode-Vorspann (und ggf. Reste)
        // vor/nach dem JSON -> sauber auf den {...}-Bereich eingrenzen.
        $start = strpos($json, '{');
        $end = strrpos($json, '}');
        if ($start === false || $end === false || $end < $start) {
            return null;
        }
        $json = substr($json, $start, $end - $start + 1);
        $j = json_decode($json, true);
        if (!is_array($j)) {
            return null;
        }
        if (isset($j['dps']) && is_array($j['dps'])) {
            return $this->stringKeys($j['dps']);
        }
        if (isset($j['data']['dps']) && is_array($j['data']['dps'])) {
            return $this->stringKeys($j['data']['dps']);
        }
        return null;
    }

    private function stringKeys(array $dps): array
    {
        $out = [];
        foreach ($dps as $k => $v) {
            $out[(string)$k] = $v;
        }
        return $out;
    }

    /**
     * Übernimmt einen DPS-Datensatz in die Variablen.
     * $isPush=true (kleiner Teil-Datensatz): sofort übernehmen.
     * $isPush=false (Vollabfrage): gerade geschaltete Werte in der Grace-Zeit
     * NICHT überschreiben (gegen die nachhinkende Tuya-Abfrage).
     */
    private function ApplyDps(array $dps, bool $isPush): void
    {
        $now = time();

        if (isset($dps[self::DP_CURRENT]) && is_numeric($dps[self::DP_CURRENT])) {
            $this->SetValueIfChanged('CurrentTemperature', (float)$this->fToC((float)$dps[self::DP_CURRENT]));
        }
        if (isset($dps[self::DP_HEATING])) {
            $this->SetValueIfChanged('Heating', strtolower((string)$dps[self::DP_HEATING]) === 'heat');
        }

        if (isset($dps[self::DP_TARGET]) && is_numeric($dps[self::DP_TARGET])) {
            if ($isPush || !$this->inGrace('TargetTemperature', $now)) {
                $t = $this->fToC((float)$dps[self::DP_TARGET]);
                if ($t >= 20 && $t <= 40) {
                    $this->SetValueIfChanged('TargetTemperature', $t);
                }
                if ($isPush) {
                    $this->clearGrace('TargetTemperature');
                }
            }
        }

        foreach (self::DP_MAP as $ident => $dp) {
            if (!isset($dps[$dp])) {
                continue;
            }
            $val = $this->truthy($dps[$dp]);
            if ($isPush) {
                $this->SetValueIfChanged($ident, $val);
                $this->clearGrace($ident);
            } elseif ($this->inGrace($ident, $now)) {
                if ($val === (bool)$this->GetValue($ident)) {
                    $this->clearGrace($ident);
                }
            } else {
                $this->SetValueIfChanged($ident, $val);
            }
            if ($ident === 'Heater') {
                $this->SetValueIfChanged('EMSwitch', (bool)$this->GetValue('Heater'));
            }
        }
    }

    // ── Grace-/Hilfslogik ─────────────────────────────────────────────────────

    private function markGrace(string $ident): void
    {
        $this->SetBuffer('grace_' . $ident, (string)(time() + self::CMD_GRACE));
    }

    private function inGrace(string $ident, int $now): bool
    {
        $until = (int)$this->GetBuffer('grace_' . $ident);
        return $until > 0 && $now < $until;
    }

    private function clearGrace(string $ident): void
    {
        $this->SetBuffer('grace_' . $ident, '0');
    }

    private function setStatusGuarded(int $code): void
    {
        if ($this->GetBuffer('LastStatus') !== (string)$code) {
            $this->SetStatus($code);
            $this->SetBuffer('LastStatus', (string)$code);
        }
    }

    private function SetValueIfChanged(string $ident, mixed $value): void
    {
        if ($this->GetValue($ident) !== $value) {
            $this->SetValue($ident, $value);
        }
    }

    private function truthy(mixed $v): bool
    {
        if (is_bool($v)) {
            return $v;
        }
        if (is_int($v) || is_float($v)) {
            return $v != 0;
        }
        if (is_string($v)) {
            return in_array(strtolower(trim($v)), ['1', 'true', 'on', 'yes'], true);
        }
        return false;
    }

    private function fToC(float $f): int
    {
        return (int)round(($f - 32) * 5 / 9);
    }

    private function cToF(int $c): int
    {
        return (int)round($c * 9 / 5 + 32);
    }

    // ── AES-GCM + IO-Kodierung ────────────────────────────────────────────────

    private function gcmEncrypt(string $key, string $plaintext, string $iv, string $aad, ?string &$tag): string
    {
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ct === false) {
            throw new \RuntimeException('openssl_encrypt fehlgeschlagen');
        }
        return $ct;
    }

    private function gcmDecrypt(string $key, string $ct, string $iv, string $aad, string $tag): ?string
    {
        if ($key === '') {
            return null;
        }
        $plain = openssl_decrypt($ct, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        return $plain === false ? null : $plain;
    }

    /** Rohbytes -> IO-Buffer (entspricht utf8_encode). */
    private function ioEncode(string $s): string
    {
        return mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1');
    }

    /** IO-Buffer -> Rohbytes (entspricht utf8_decode). */
    private function ioDecode(string $s): string
    {
        return mb_convert_encoding($s, 'ISO-8859-1', 'UTF-8');
    }

    // ── Tuya-Cloud: Local Key automatisch abrufen ─────────────────────────────

    public function FetchKeyFromCloud(): void
    {
        $id = trim($this->ReadPropertyString('CloudAccessID'));
        $secret = trim($this->ReadPropertyString('CloudAccessSecret'));
        $region = strtolower(trim($this->ReadPropertyString('CloudRegion'))) ?: 'eu';
        $devId = trim($this->ReadPropertyString('SpaDeviceID'));

        if ($id === '' || $secret === '') {
            echo "Bitte zuerst Tuya-Cloud Access-ID und Access-Secret eintragen.\n";
            return;
        }
        $base = 'https://openapi.tuya' . $region . '.com';

        $token = $this->cloudGetToken($base, $id, $secret, $tErr);
        if ($token === null) {
            echo "Token-Abruf fehlgeschlagen: {$tErr}\n";
            return;
        }

        if ($devId === '') {
            echo "Bitte die Device-ID eintragen (oder über tinytuya/Tuya-Portal ermitteln) und erneut klicken.\n";
            return;
        }

        $dev = $this->cloudGet($base, $id, $secret, $token, "/v1.0/devices/{$devId}", $dErr);
        if (!is_array($dev) || empty($dev['result'])) {
            echo "Geräte-Detail-Abruf fehlgeschlagen: {$dErr}\n";
            echo "Hinweis: In der Tuya-Cloud muss die 'IoT Core'-API abonniert und das Gerät verknüpft sein.\n";
            return;
        }
        $r = $dev['result'];
        $localKey = $r['local_key'] ?? '';
        if ($localKey === '') {
            echo "Im Geräte-Detail war kein local_key enthalten.\n";
            return;
        }
        IPS_SetProperty($this->InstanceID, 'SpaLocalKey', $localKey);
        if (!empty($r['ip'])) {
            echo "Cloud-IP-Hinweis: {$r['ip']}\n";
        }
        IPS_ApplyChanges($this->InstanceID);
        echo "ERFOLG: Local Key abgerufen und eingetragen (Länge " . strlen($localKey) . ").\nBitte Konfiguration speichern/übernehmen.\n";
    }

    private function cloudGetToken(string $base, string $id, string $secret, ?string &$err): ?string
    {
        $err = '';
        $res = $this->cloudRequest($base, $id, $secret, '', 'GET', '/v1.0/token?grant_type=1', '', $err);
        if (!is_array($res)) {
            return null;
        }
        if (empty($res['success'])) {
            $err = ($res['msg'] ?? 'unbekannt') . ' (code ' . ($res['code'] ?? '?') . ')';
            return null;
        }
        return $res['result']['access_token'] ?? null;
    }

    private function cloudGet(string $base, string $id, string $secret, string $token, string $path, ?string &$err): ?array
    {
        return $this->cloudRequest($base, $id, $secret, $token, 'GET', $path, '', $err);
    }

    private function cloudRequest(string $base, string $id, string $secret, string $token, string $method, string $path, string $body, ?string &$err): ?array
    {
        $err = '';
        $t = (string)(int)round(microtime(true) * 1000);
        $contentSha = hash('sha256', $body);
        $stringToSign = $method . "\n" . $contentSha . "\n" . '' . "\n" . $path;
        $signStr = $id . $token . $t . $stringToSign;
        $sign = strtoupper(hash_hmac('sha256', $signStr, $secret));

        $headers = [
            'client_id: ' . $id,
            'sign: ' . $sign,
            't: ' . $t,
            'sign_method: HMAC-SHA256',
            'Content-Type: application/json',
        ];
        if ($token !== '') {
            $headers[] = 'access_token: ' . $token;
        }

        $ch = curl_init($base . $path);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_TIMEOUT, 15);
        if ($body !== '') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $out = curl_exec($ch);
        if ($out === false) {
            $err = 'HTTP: ' . curl_error($ch);
            curl_close($ch);
            return null;
        }
        curl_close($ch);
        $j = json_decode($out, true);
        if (!is_array($j)) {
            $err = 'ungültige Antwort: ' . substr($out, 0, 200);
            return null;
        }
        return $j;
    }

    // ── Diagnose-Knopf ────────────────────────────────────────────────────────

    public function TestConnection(): void
    {
        $ip  = trim($this->ReadPropertyString('SpaIP'));
        $key = $this->ReadPropertyString('SpaLocalKey');
        $pid = $this->getParentID();

        echo "===== DIAGNOSE =====\n";
        echo "PHP: " . PHP_VERSION . "\n";
        echo "GCM (aes-128-gcm): " . (in_array('aes-128-gcm', openssl_get_cipher_methods(), true) ? 'ja' : 'NEIN!') . "\n";
        echo "mbstring: " . (function_exists('mb_convert_encoding') ? 'ja' : 'NEIN!') . "\n";

        echo "\n--- Konfiguration ---\n";
        echo "IP: {$ip}\n";
        echo "Local-Key-Länge: " . strlen($key) . " (soll 16)\n";

        echo "\n--- Netzwerk-Test (direkt aus Symcon/Docker heraus) ---\n";
        $t0 = microtime(true);
        $fp = @stream_socket_client('tcp://' . $ip . ':' . self::TUYA_PORT, $errno, $errstr, 5.0);
        $ms = (int)round((microtime(true) - $t0) * 1000);
        if ($fp) {
            echo "TCP {$ip}:" . self::TUYA_PORT . " ERREICHBAR ✅ ({$ms} ms)\n";
            echo ">>> Symcon erreicht den Spa. Liegt also am Client-Socket, nicht am Netzwerk.\n";
            @fclose($fp);
        } else {
            echo "TCP {$ip}:" . self::TUYA_PORT . " NICHT erreichbar ❌ ({$ms} ms)\n";
            echo "    Fehler: {$errstr} (errno {$errno})\n";
            echo ">>> Symcon (Docker) kommt NICHT an die Spa-IP – das ist ein Docker-NETZWERK-Problem!\n";
            echo "    Lösung: Symcon-Container auf 'Host'-Netzwerk umstellen (oder macvlan).\n";
        }

        echo "\n--- Client-Socket (Parent " . ($pid ?: 'KEINER') . ") ---\n";
        if ($pid > 0) {
            $inst = @IPS_GetInstance($pid);
            echo "Status: " . ($inst['InstanceStatus'] ?? '?') . " (102 = aktiv/verbunden)\n";
            echo "Host: " . @IPS_GetProperty($pid, 'Host') . "\n";
            echo "Port: " . @IPS_GetProperty($pid, 'Port') . "\n";
            echo "Open: " . (@IPS_GetProperty($pid, 'Open') ? 'an' : 'aus') . "\n";
        }
        echo "HasActiveParent: " . ($this->HasActiveParent() ? 'ja' : 'nein') . "\n";

        echo "\n--- Modul-Zustand ---\n";
        echo "IoState: " . ($this->GetBuffer('IoState') ?: '(leer)') . "\n";
        echo "SessionKey-Länge: " . strlen($this->sessionKey()) . "\n";

        echo "\n--- Letzter gesendeter Frame (mein Code) ---\n";
        echo ($this->GetBuffer('LastTX') ?: '(noch nichts gesendet)') . "\n";
        echo "als IO-Buffer (utf8): " . ($this->GetBuffer('LastTXBuf') ?: '-') . "\n";

        echo "\n--- Zuletzt empfangene Rohbytes ---\n";
        echo ($this->GetBuffer('LastRX') ?: '(noch nichts empfangen)') . "\n";
        echo "Letzte DPS: " . ($this->GetBuffer('LastDps') ?: '(noch keine)') . "\n";

        echo "\n--- Aktion ---\n";
        if ($this->HasActiveParent()) {
            $this->startHandshake();
            echo "Handshake angestoßen. Bitte 2 s warten und ERNEUT 'Verbindung testen'\n";
            echo "klicken – dann zeigen 'Letzter Frame' und 'Rohbytes' das Ergebnis.\n";
        } else {
            echo "Socket NICHT aktiv. Prüfe IP/Port/Open oben und ob der Spa erreichbar ist\n";
            echo "(läuft evtl. noch die alte Brücke / Intex-App und blockiert Port 6668?).\n";
        }
    }

    // ── Visualisierung ────────────────────────────────────────────────────────

    private function BuildStateJSON(): string
    {
        $schedule = json_decode($this->GetValue('Schedule'), true);
        if (!is_array($schedule)) {
            $schedule = [];
        }
        return json_encode([
            'connected' => (bool)$this->GetValue('Connected'),
            'power'     => (bool)$this->GetValue('Power'),
            'heater'    => (bool)$this->GetValue('Heater'),
            'filter'    => (bool)$this->GetValue('Filter'),
            'bubbles'   => (bool)$this->GetValue('Bubbles'),
            'jets'      => (bool)$this->GetValue('Jets'),
            'sanitizer' => (bool)$this->GetValue('Sanitizer'),
            'heating'   => (bool)$this->GetValue('Heating'),
            'current'   => (float)$this->GetValue('CurrentTemperature'),
            'target'    => (int)$this->GetValue('TargetTemperature'),
            'schedule'  => $schedule,
        ]);
    }

    private function UpdateVisualization(): void
    {
        $this->UpdateVisualizationValue($this->BuildStateJSON());
    }

    public function GetVisualizationTile(): string
    {
        $file = __DIR__ . '/tile.html';
        if (!is_file($file)) {
            return '<div style="padding:16px;font-family:sans-serif;">Kachel konnte nicht geladen werden (tile.html fehlt im Modulordner).</div>';
        }
        $html = @file_get_contents($file);
        if (!is_string($html)) {
            return '<div style="padding:16px;font-family:sans-serif;">Kachel konnte nicht gelesen werden.</div>';
        }
        return str_replace('/*INITIAL_STATE*/null', $this->BuildStateJSON(), $html);
    }

    // ── Profile ───────────────────────────────────────────────────────────────

    private function CreateProfiles(): void
    {
        if (!IPS_VariableProfileExists('ISPA.Temperature')) {
            IPS_CreateVariableProfile('ISPA.Temperature', 2);
            IPS_SetVariableProfileText('ISPA.Temperature', '', ' °C');
            IPS_SetVariableProfileValues('ISPA.Temperature', 0, 50, 0.5);
            IPS_SetVariableProfileIcon('ISPA.Temperature', 'Temperature');
        }
        if (!IPS_VariableProfileExists('ISPA.TargetTemp')) {
            IPS_CreateVariableProfile('ISPA.TargetTemp', 1);
            IPS_SetVariableProfileText('ISPA.TargetTemp', '', ' °C');
            IPS_SetVariableProfileValues('ISPA.TargetTemp', 20, 40, 1);
            IPS_SetVariableProfileIcon('ISPA.TargetTemp', 'Temperature');
        }
    }
}
