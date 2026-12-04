/*
 * AetherPulse — the signatures of the common Linux artefacts.
 *
 * These rules describe the *files* an intrusion leaves behind: the
 * droppers, the configuration files of the implants, the artefacts of
 * the tools that are used on a compromised host.
 *
 * They are written to be matched against the content of a file, not
 * against the memory of a process - use the "scan" command for that.
 *
 * The patterns are shaped, not bare: a file that merely mentions
 * "private_key" is not an implant, a file that assigns a private key
 * to a server is.
 */

rule AetherPulse_File_Cron_Backdoor
{
    meta:
        scope = "text"
        description = "A crontab entry that fetches and runs something"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1053.003"
        category = "persistence"
    strings:
        $cron_fetch = /@reboot[^\n]{0,200}(curl|wget|nc|bash|python|perl)/
        $cron_every = /\* \* \* \* \*[^\n]{0,200}(curl|wget|nc|python[0-9.]?\s+-c)/
        $cron_tmp = /\/tmp\/[^\s]{1,60}\s*&&/
    condition:
        any of them
}

rule AetherPulse_File_Backdoor_Script
{
    meta:
        scope = "text"
        description = "A shell script that connects back to a remote host"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1059.004"
        category = "command-and-control"
    strings:
        $devtcp = "/dev/tcp/"
        $reverse = "bash -i"
        $exec = ">& /dev/tcp/"
        $mkfifo = "mkfifo "
        $tailfifo = "tail -f /tmp/"
        $nc_pipe = "nc -e /bin/bash"
    condition:
        ($devtcp and ($reverse or $exec or $mkfifo)) or
        ($mkfifo and $tailfifo) or
        $nc_pipe
}

rule AetherPulse_File_Implant_Configuration
{
    meta:
        scope = "text"
        description = "The configuration of a known Linux implant"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1071"
        category = "command-and-control"
    strings:
        $sliver = /server_host\s*[:=]\s*["']?[a-z0-9.-]+/
        $sliver2 = /private_key\s*[:=]\s*["']?[A-Za-z0-9+\/=]{16,}/
        $sliver3 = /pbkdf2[^\n]{0,40}hash/
        $beacon = /watermark\s*[:=]/
        $beacon2 = /sleep_time\s*[:=]\s*[0-9]/
        $mythic = /c2_server\s*[:=]/
        $empire = /ProfileName\s*[:=]\s*["']/
        $havoc = /\bC2_[A-Za-z_]+\s*[:=]/
        $covenant = /ServerAddress\s*[:=]/
    condition:
        2 of them
}

rule AetherPulse_File_Shell_History_Manipulation
{
    meta:
        scope = "text"
        description = "A script that cleans the traces of its own execution"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1070.003"
        category = "defence-evasion"
    strings:
        $h1 = "history -c"
        $h2 = "export HISTFILE=/dev/null"
        $h3 = "unset HISTFILE"
        $h4 = "rm -f ~/.bash_history"
        $h5 = "HISTSIZE=0"
    condition:
        any of them
}

rule AetherPulse_File_Reverse_Shell_Payload
{
    meta:
        scope = "binary"
        description = "The bytes of a compiled reverse shell"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1059.004"
        category = "command-and-control"
    strings:
        /* dup2(socket, 0); dup2(socket, 1); execve("/bin/sh") */
        $socketcall = { 31 C0 50 50 50 40 90 8B ?? 50 6A 66 58 99 6A 02 }
        /* the "/bin/sh" literal next to a socket syscall */
        $binsh = "/bin/sh"
        $connect = { 66 68 ?? ?? ?? ?? 66 68 00 00 00 00 43 }
    condition:
        $connect and $binsh
}

rule AetherPulse_File_Keylogger_Output
{
    meta:
        scope = "text"
        description = "The output format of a Linux keylogger"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1056.001"
        category = "collection"
    strings:
        $k1 = "python-keylogger"
        $k2 = "keylogger.log"
        $k3 = "/var/log/keys.log"
        $k4 = "xinput test --"
        $k5 = "xdotool type --"
        $k6 = "keystrokes.log"
    condition:
        2 of them
}

rule AetherPulse_File_Ransom_Note
{
    meta:
        scope = "text"
        description = "The language of a ransom note"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1486"
        category = "impact"
    strings:
        $r1 = "your files have been encrypted" nocase
        $r2 = "to decrypt your files" nocase
        $r3 = "send bitcoin" nocase
        $r4 = "decryption key" nocase
        $r5 = "pay the ransom" nocase
        $r6 = "recover your files" nocase
    condition:
        2 of them
}

rule AetherPulse_File_Webshell
{
    meta:
        scope = "text"
        description = "A PHP or JSP page that runs a command from the request"
        author = "AetherPulse"
        severity = "critical"
        mitre = "T1505.003"
        category = "persistence"
    strings:
        $php1 = "<?php"
        $php2 = "shell_exec("
        $php3 = "system($_"
        $php4 = "passthru("
        $php5 = "eval($_"
        $jsp1 = "Runtime.getRuntime().exec("
        $jsp2 = "request.getParameter("
    condition:
        ($php1 and any of ($php2, $php3, $php4, $php5)) or
        ($jsp1 and $jsp2)
}

rule AetherPulse_File_SSH_Authorized_Key_Injection
{
    meta:
        scope = "text"
        description = "An authorized_keys file with a key that was appended silently"
        author = "AetherPulse"
        severity = "high"
        mitre = "T1098.004"
        category = "persistence"
    strings:
        $key = /ssh-(rsa|ed25519|dss)\s+AAAA/
        $comment = /root@|ubuntu@|admin@/
    condition:
        $key and $comment
}
