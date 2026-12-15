/*
  Example YARA rules for evidence triage. MIT licensed, written for ForenSight.
  They are deliberately generic: a hit means "look closer", not "malware confirmed".
*/
rule FS_Meterpreter_Strings
{
    meta:
        description = "Strings commonly found in Metasploit Meterpreter payloads or staging traffic"
        author = "Adeel Ahmad"
    strings:
        $a = "metsrv" ascii nocase
        $b = "ReflectiveLoader" ascii
        $c = "stdapi_" ascii
    condition:
        2 of them
}

rule FS_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute cradle"
        author = "Adeel Ahmad"
    strings:
        $iex = "IEX" ascii nocase
        $dl1 = "DownloadString" ascii nocase
        $dl2 = "Invoke-WebRequest" ascii nocase
        $enc = "-EncodedCommand" ascii nocase
    condition:
        $iex and ($dl1 or $dl2) or $enc
}

rule FS_EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test string (harmless; used in tests)"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
