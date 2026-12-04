/*
 * AetherPulse — the bundled YARA rules.
 *
 * These are the rules that ship with the engine. They look for the
 * shapes that show up on a Linux host when something is wrong: the
 * tools that download and execute, the strings that belong to a
 * reverse shell, the packers that hide a payload.
 *
 * The rules are deliberately conservative: a rule that fires on
 * ordinary software is worse than no rule at all, because it teaches
 * the analyst to ignore the output.
 *
 * That is why the patterns are *shaped* and not bare: "cat /etc/shadow"
 * is a command, while "shadow" is a word. A bare word is in half of
 * the binaries on the host - a command is not.
 *
 * Written for the AetherPulse YARA engine - no external modules.
 */

rule AetherPulse_Download_And_Execute
{
    meta:
        scope = "text"
        description = "A downloader pipes a remote script straight into a shell"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1059.004"
        category = "execution"
    strings:
        $pipe_shell = /(curl|wget)[ -~]{0,120}\|[ -~]{0,20}(ba|z|k|da)?sh/
        $pipe_python = /(curl|wget)[ -~]{0,120}\|[ -~]{0,20}python[0-9.]?/
        $fetch_exec  = /(curl|wget)[ -~]{0,120}&&[ -~]{0,20}(chmod|bash|sh)/
        $fetch_exec2 = /(curl|wget)[ -~]{0,120};\s*(ba|z|k|da)?sh\b/
        $fetch_chmod = /(curl|wget)[ -~]{0,120};\s*chmod\s+\+x\s+[ -~]{0,40}\/tmp\//
        $fetch_tmp = /(curl|wget)[ -~]{0,120}-o[ -~]{0,20}\/tmp\/[ -~]{0,40}(chmod|sh|bash)/
    condition:
        any of them
}

rule AetherPulse_Reverse_Shell
{
    meta:
        scope = "text"
        description = "A command that connects a shell back to a remote host"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1059.004"
        category = "command-and-control"
    strings:
        $bash  = "/bin/bash -i >& /dev/tcp/"
        $bash2 = "bash -i >& /dev/tcp/"
        $sh    = "/bin/sh -i >& /dev/tcp/"
        $nc_e  = "nc -e /bin/sh"
        $nc_e2 = "ncat -e /bin/sh"
        $socat = "socat TCP:"
        $perl  = "perl -e 'use Socket"
        $ruby  = "ruby -rsocket -e"
    condition:
        any of them
}

rule AetherPulse_Python_One_Liner_Reverse_Shell
{
    meta:
        scope = "text"
        description = "Python code that opens a socket back to a remote host"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1059.006"
        category = "command-and-control"
    strings:
        $s1 = "socket.socket(socket.AF_INET"
        $s2 = "os.dup2(s.fileno()"
        $s3 = "pty.spawn("
        $s4 = "subprocess.call([\"/bin/sh\""
    condition:
        2 of them
}

rule AetherPulse_Encoded_Command_Line
{
    meta:
        scope = "text"
        description = "A command line that hides its payload behind base64"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1027"
        category = "defence-evasion"
    strings:
        $b64_bash = /base64\s+(-d|--decode)[^\n]{0,80}\|[^\n]{0,40}(ba|z|k|da)?sh/
        $b64_pipe = /\|[^\n]{0,30}base64\s+(-d|--decode)/
        $b64_ps   = "FromBase64String"
        $b64_cert = "-EncodedCommand"
        $b64_xor = /base64[^\n]{0,40}\|[^\n]{0,40}xxd\s+-r/
    condition:
        any of them
}

rule AetherPulse_History_Tampering
{
    meta:
        scope = "text"
        description = "The shell history is being erased"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1070.003"
        category = "defence-evasion"
    strings:
        $h1 = "history -c"
        $h2 = "unset HISTFILE"
        $h3 = "export HISTSIZE=0"
        $h4 = "rm -rf ~/.bash_history"
        $h5 = "HISTFILE=/dev/null"
        $h6 = "shred -u"
    condition:
        any of them
}

rule AetherPulse_Credential_Dumping
{
    meta:
        scope = "text"
        description = "A tool that reads the credential stores of the host"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1555"
        category = "credential-access"
    strings:
        $mimi_logon = "sekurlsa::logonpasswords"
        $mimi_dump  = "lsadump::hashes"
        $mimi_mini  = "sekurlsa::minidump"
        $shadow     = /cat\s+[^\n]{0,30}\/etc\/shadow/
        $secrets    = "secretsdump.py"
        $john       = /john\s+[^\n]{0,40}--format=(NTLM|raw|hash)/
        $hashcat    = /[\n;&|]\s*hashcat\s+-m\s+[0-9]{2,}\s/
        $gpg_dump   = /gpg\s+[^\n]{0,30}--export-secret-keys/
    condition:
        any of them
}

rule AetherPulse_SSH_Key_Theft
{
    meta:
        scope = "text"
        description = "The private keys of the host are being collected"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1552.004"
        category = "credential-access"
    strings:
        $cat_key  = /cat\s+[^\n]{0,40}\.ssh\/(id_rsa|id_ed25519|id_ecdsa|id_dsa)/
        $scp_key  = /scp\s+[^\n]{0,120}\.ssh\/id_(rsa|ed25519|ecdsa|dsa)/
        $tar_key  = /tar\s+[^\n]{0,80}\.ssh(\/|\s)/
        $find_key = /find\s+[^\n]{0,80}-name\s+[^\n]{0,20}id_(rsa|ed25519|ecdsa|dsa)/
        $inject   = /ssh-copy-id\s+[^\n]{0,80}authorized_keys/
    condition:
        any of them
}

rule AetherPulse_Shadow_Copy_Deletion
{
    meta:
        scope = "text"
        description = "The shadow copies are being destroyed, the classic step before ransomware"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1490"
        category = "impact"
    strings:
        $vssadmin = "vssadmin delete shadows"
        $wmic     = "Win32_ShadowCopy"
        $bcdedit  = /bcdedit[^\n]{0,40}recoveryenabled\s+No/
        $rmbackup = /rm\s+-rf\s+\/var\/backups/
    condition:
        any of them
}

rule AetherPulse_Disabled_Security_Tool
{
    meta:
        scope = "text"
        description = "A defensive tool is being switched off"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1562.001"
        category = "defence-evasion"
    strings:
        $systemd_stop = /systemctl\s+(stop|disable|mask)\s+(auditd|falco|wazuh|suricata|faldaemon|osquery|falco)/
        $service_stop = /service\s+(auditd|suricata|wazuh|osquery)\s+(stop|disable)/
        $setenforce   = /setenforce\s+0/
        $apparmor     = /aa-(disable|remove)/
        $ufw          = /ufw\s+disable/
        $iptables     = /iptables\s+(-F|--flush)/
        $nft          = /nft\s+flush\s+ruleset/
    condition:
        any of them
}

rule AetherPulse_Suspicious_Persistence
{
    meta:
        scope = "text"
        description = "A mechanism that makes a program survive a reboot"
        author = "AetherPulse"
        severity = "medium"
        mitre = "T1547"
        category = "persistence"
    strings:
        $cron_write  = /(>|tee)\s+[^\n]{0,20}\/etc\/cron\.[a-z]+\//
        $cron_file   = /\/etc\/cron\.[a-z]+\/[a-z0-9_-]{2,40}/
        $cron_cmd    = /echo\s+[^\n]{0,120}\|\s*[^\n]{0,20}crontab\s+-/
        $systemd     = /(>|tee)\s+[^\n]{0,20}\/etc\/systemd\/system\//
        $systemd_on  = /systemctl\s+enable\s+[a-z0-9_.-]+\.service/
        $rc_local    = /(>|tee)\s+[^\n]{0,20}\/etc\/rc\.local/
        $bashrc      = /(curl|wget|base64|nohup|python[0-9.]?\s+-c|chmod)\b[^\n]{0,300}\/\.(bashrc|profile|zshrc)/
        $bashrc_tee  = /tee\s+-a\s+[^\n]{0,20}\/\.(bashrc|profile|zshrc)/
        $ld_preload  = /(>|tee)\s+[^\n]{0,20}\/etc\/ld\.so\.preload/
    condition:
        any of them
}

rule AetherPulse_Process_Injection_Shellcode
{
    meta:
        scope = "binary"
        description = "The bytes of a classic Linux shellcode"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1055"
        category = "execution"
    strings:
        /* push "/bin/sh" on the stack */
        $push_binsh = { 68 2F 2F 62 69 6E 2F 73 68 }
        /* socket(AF_INET, SOCK_STREAM, 0) */
        $socket = { 6A 66 58 99 6A 02 }
        /* the dup2(socket, 0/1/2) prologue of a socket shell */
        $dup2 = { 48 89 ?? 48 89 ?? 48 89 ?? }
        /* ptrace(PTRACE_TRACEME) to hide from the debugger */
        $ptrace = { 48 C7 C7 ?? ?? ?? ?? 48 89 ?? E8 ?? ?? ?? ?? }
    condition:
        $push_binsh and 1 of ($socket, $dup2, $ptrace)
}

rule AetherPulse_Memory_Only_Payload
{
    meta:
        scope = "any"
        description = "A payload that is written into memory instead of onto the disk"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1055"
        category = "defence-evasion"
    strings:
        $memfd = /memfd:(deleted|[a-zA-Z_][a-zA-Z0-9_]{2,})/
        $elf = { 7F 45 4C 46 }
        $ctypes = /ctypes[^\n]{0,60}(CDLL|windll)/
    condition:
        $memfd and ($elf or $ctypes)
}

rule AetherPulse_UFW_Bypass_Attempt
{
    meta:
        scope = "text"
        description = "A command that touches the firewall rules by hand"
        author = "AetherPulse"
        severity = "medium"
        mitre = "T1562.004"
        category = "defence-evasion"
    strings:
        $chain = /iptables\s+-I\s+INPUT/
        $accept = /iptables\s+-A\s+INPUT\s+-j\s+ACCEPT/
        $nft = /nft\s+add\s+rule\s+inet\s+filter\s+input/
        $firewall_stop = /systemctl\s+stop\s+ufw/
    condition:
        any of them
}

rule AetherPulse_Container_Escape_Attempt
{
    meta:
        scope = "text"
        description = "A command that tries to break out of a container"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1611"
        category = "privilege-escalation"
    strings:
        $docker_sock = /(curl|wget)[^\n]{0,60}unix:\/\/\/var\/run\/docker\.sock/
        $docker_api = /\/containers\/create/
        $nsenter = /nsenter\s+-t\s+1\s+-m/
        $cgroup_escape = "release_agent"
        $mount_host = /mount[^\n]{0,40}--bind[^\n]{0,40}\/host/
    condition:
        any of them
}

rule AetherPulse_Miner_Binary
{
    meta:
        scope = "any"
        description = "The strings of a cryptocurrency miner"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1496"
        category = "impact"
    strings:
        $pool1 = "stratum+tcp://"
        $pool2 = "stratum+ssl://"
        $xmr = "xmrig"
        $miner1 = "--donate-level"
        $miner2 = "randomx"
        $miner3 = "cryptonight"
        $miner4 = "nicehash"
    condition:
        2 of them
}

rule AetherPulse_Cloud_Credential_Theft
{
    meta:
        scope = "any"
        description = "The credentials of the cloud provider are being read"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1552.005"
        category = "credential-access"
    strings:
        $aws = /cat[^\n]{0,40}\.aws\/credentials/
        $gcp = "application_default_credentials.json"
        $azure = ".azure/accessTokens.json"
        $k8s = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        $kube = /KUBECONFIG=\S+/
    condition:
        any of them
}

rule AetherPulse_Suspicious_Network_Utility
{
    meta:
        scope = "text"
        description = "A network utility used in a way that is rarely legitimate"
        author = "AetherPulse"
        severity = "medium"
        mitre = "T1048"
        category = "command-and-control"
    strings:
        $chisel = /chisel\s+client\s+/
        $ngrok = /ngrok\s+(http|tcp)\s/
        $frp = /frpc\s+-c\s+/
        $proxychains = /proxychains[4]?\s+(-f\s+\S+\s+)?(curl|wget|git|ssh|nc|python|nmap)/
        $localtunnel = /\blt\s+--port\s+[0-9]+/
        $cloudflared = /cloudflared\s+tunnel\s+/
    condition:
        any of them
}

rule AetherPulse_Anonymity_Tool
{
    meta:
        scope = "text"
        description = "A tool that is used to hide where a connection comes from"
        author = "AetherPulse"
        severity = "medium"
        mitre = "T1090"
        category = "command-and-control"
    strings:
        $torsocks = /[\n;&|]\s*torsocks[4]?\s+(curl|wget|git|ssh|nc|python|nmap)/
        $torify = /[\n;&|]\s*torify\s+(curl|wget|git|ssh|nc|python|nmap)/
        $i2p = /i2p-tunnel|--i2p-tunnel/
        $openvpn = /openvpn\s+--config\s+\S+\.ovpn/
        $torrc = /HiddenServiceDir\s+\S*\/tor[\s\S]{0,200}HiddenServicePort/
    condition:
        any of them
}

rule AetherPulse_Suspicious_Sudo_Usage
{
    meta:
        scope = "text"
        description = "A command that runs as root without asking"
        author = "AetherPulse"
        severity = "medium"
        mitre = "T1548.003"
        category = "privilege-escalation"
    strings:
        $s1 = "sudo -S "
        $s2 = /echo\s+[^\n]{0,80}\|\s*sudo\s+-S\s/
        $s3 = "sudo -n "
        $s4 = /su\s+-c\s+["'][^"']{4,}["']/
    condition:
        any of them
}

rule AetherPulse_Log_Tampering
{
    meta:
        scope = "text"
        description = "The logs of the host are being destroyed"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1070.002"
        category = "defence-evasion"
    strings:
        $rm_log = /rm\s+(-[a-zA-Z]+\s+)*\/var\/log\//
        $trunc_log = /truncate[^\n]{0,20}-s\s*0[^\n]{0,20}\/var\/log/
        $shred_log = /shred[^\n]{0,20}-u[^\n]{0,20}\/var\/log/
        $redirect_log = />\s*\/var\/log\/(auth\.log|syslog|wtmp|btmp)/
        $journal = /journalctl[^\n]{0,20}--vacuum/
        $utmp = /utmpdump[^\n]{0,40}\//
    condition:
        any of them
}
