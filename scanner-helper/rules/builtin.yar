/*
 * PCL 多线程下载器 · 本地扫描助手内置 YARA 规则
 *
 * 这些规则用于补充 Magika 的文件类型识别与 pefile / LnkParse3 / oletools 的静态检查，
 * 主要覆盖常见钓鱼加载器与脚本下载执行手法（包括中文“银狐”类远控常用的快捷方式/脚本入口）。
 * 规则只基于公开可见的行为特征，不代表对任何具体样本家族的精确命名；
 * severity 取 malicious 或 suspicious，suspicious 在“自动帮我处理”模式下也会被拦截。
 */

rule EICAR_Test_File
{
    meta:
        severity = "malicious"
        title = "EICAR 反病毒测试文件"
        description = "命中标准 EICAR 测试字符串，用于验证扫描链路是否生效。"
    strings:
        $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii nocase
        $b = "X5O!P%@AP" ascii
    condition:
        all of them
}

rule SilverFox_LNK_Encoded_PowerShell
{
    meta:
        severity = "malicious"
        title = "快捷方式调用编码 PowerShell（钓鱼快捷方式特征）"
        description = "LNK 快捷方式参数包含 PowerShell 编码命令，并带有隐藏窗口/绕过策略/下载执行等特征。"
    strings:
        $magic = { 4C 00 00 00 01 14 02 00 }
        $ps = "powershell" ascii wide nocase
        $pwsh = "pwsh" ascii wide nocase
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = " -e " ascii wide nocase
        $b64 = "frombase64string" ascii wide nocase
        $hidden = "hidden" ascii wide nocase
        $bypass = "bypass" ascii wide nocase
        $dl = "downloadstring" ascii wide nocase
        $dl2 = "downloadfile" ascii wide nocase
        $iex = "invoke-expression" ascii wide nocase
        $iex2 = " iex " ascii wide nocase
    condition:
        $magic at 0 and ($ps or $pwsh) and ($enc1 or $enc2 or $enc3 or $b64)
        and ($hidden or $bypass or $dl or $dl2 or $iex or $iex2)
}

rule SilverFox_LNK_Suspicious_Command
{
    meta:
        severity = "suspicious"
        title = "快捷方式调用脚本解释器或远程地址"
        description = "LNK 快捷方式中同时出现脚本解释器（PowerShell/CMD/mshta/rundll32/wscript）与远程地址等可疑参数。"
    strings:
        $magic = { 4C 00 00 00 01 14 02 00 }
        $ps = "powershell" ascii wide nocase
        $pwsh = "pwsh" ascii wide nocase
        $cmd = "cmd.exe" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
        $rundll = "rundll32" ascii wide nocase
        $wscript = "wscript" ascii wide nocase
        $cscript = "cscript" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $hidden = "hidden" ascii wide nocase
        $bypass = "bypass" ascii wide nocase
    condition:
        $magic at 0
        and 2 of ($ps, $pwsh, $cmd, $mshta, $rundll, $wscript, $cscript, $http, $https, $hidden, $bypass)
}

rule Suspicious_Encoded_PowerShell
{
    meta:
        severity = "suspicious"
        title = "PowerShell 编码命令并隐藏执行"
        description = "出现 PowerShell 编码命令，并伴随隐藏窗口、绕过执行策略或远程下载等高风险参数。"
    strings:
        $ps = "powershell" ascii wide nocase
        $pwsh = "pwsh" ascii wide nocase
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $b64 = "frombase64string" ascii wide nocase
        $hidden = "hidden" ascii wide nocase
        $bypass = "bypass" ascii wide nocase
        $dl = "downloadstring" ascii wide nocase
        $dl2 = "downloadfile" ascii wide nocase
        $iex = "invoke-expression" ascii wide nocase
        $iex2 = " iex " ascii wide nocase
        $webclient = "webclient" ascii wide nocase
    condition:
        ($ps or $pwsh) and ($enc1 or $enc2 or $b64)
        and ($hidden or $bypass or $dl or $dl2 or $iex or $iex2 or $webclient)
}

rule Suspicious_Script_Download_Execute
{
    meta:
        severity = "suspicious"
        title = "脚本下载并执行远程内容"
        description = "同时出现下载命令与立即执行的调用，常见于木马下载器或投放脚本。"
    strings:
        $dl1 = "downloadstring" ascii wide nocase
        $dl2 = "downloadfile" ascii wide nocase
        $dl3 = "invoke-webrequest" ascii wide nocase
        $dl4 = "start-bitstransfer" ascii wide nocase
        $dl5 = "certutil" ascii wide nocase
        $dl6 = "bitsadmin" ascii wide nocase
        $dl7 = "wget " ascii wide nocase
        $dl8 = "curl " ascii wide nocase
        $ex1 = "invoke-expression" ascii wide nocase
        $ex2 = " iex " ascii wide nocase
        $ex3 = "start-process" ascii wide nocase
        $ex4 = "shell.execute" ascii wide nocase
        $ex5 = "cmd /c" ascii wide nocase
        $ex6 = "cmd.exe /c" ascii wide nocase
    condition:
        2 of ($dl1, $dl2, $dl3, $dl4, $dl5, $dl6, $dl7, $dl8)
        or (1 of ($dl1, $dl2, $dl3, $dl4, $dl5, $dl6, $dl7, $dl8)
            and 1 of ($ex1, $ex2, $ex3, $ex4, $ex5, $ex6))
}

rule Suspicious_LOLBin_Abuse
{
    meta:
        severity = "suspicious"
        title = "滥用系统自带程序执行脚本（LOLBin）"
        description = "mshta/regsvr32/rundll32/certutil/wmic 等系统程序被用于执行脚本或远程内容。"
    strings:
        $mshta = "mshta" ascii wide nocase
        $regsvr = "regsvr32" ascii wide nocase
        $rundll = "rundll32" ascii wide nocase
        $certutil = "certutil" ascii wide nocase
        $wmic = "wmic process call create" ascii wide nocase
        $script = "javascript:" ascii wide nocase
        $vbscript = "vbscript:" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $scrobj = "scrobj.dll" ascii wide nocase
        $decode = "-decode" ascii wide nocase
    condition:
        ($mshta and ($script or $vbscript or $http or $https))
        or ($regsvr and $scrobj and ($http or $https))
        or ($rundll and ($script or $vbscript))
        or ($certutil and $decode and $http)
        or $wmic
}

rule Suspicious_RTF_ObjectUpdate_Chain
{
    meta:
        severity = "suspicious"
        title = "RTF 文档包含对象更新或嵌入对象"
        description = "RTF 文档包含 \\objupdate / \\objdata 等对象更新结构，并出现脚本或远程地址。"
    strings:
        $rtf = "{\\rtf" ascii
        $obj1 = "\\objupdate" ascii nocase
        $obj2 = "\\objdata" ascii nocase
        $obj3 = "\\objclass" ascii nocase
        $ps = "powershell" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
        $cmd = "cmd.exe" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
    condition:
        $rtf at 0 and ($obj1 or $obj2 or $obj3) and ($ps or $mshta or $cmd or $http or $https)
}

rule Suspicious_Office_AutoExec_Dropper
{
    meta:
        severity = "suspicious"
        title = "Office 宏自动执行并调用高危对象"
        description = "文档中出现自动执行宏入口，并同时使用 Shell/CreateObject/URLDownloadToFile 等对象或脚本。"
    strings:
        $auto1 = "autoopen" ascii wide nocase
        $auto2 = "document_open" ascii wide nocase
        $auto3 = "workbook_open" ascii wide nocase
        $auto4 = "auto_open" ascii wide nocase
        $obj1 = "wscript.shell" ascii wide nocase
        $obj2 = "shell.application" ascii wide nocase
        $obj3 = "createobject" ascii wide nocase
        $obj4 = "urldownloadtofile" ascii wide nocase
        $obj5 = "winhttp" ascii wide nocase
        $payload1 = "powershell" ascii wide nocase
        $payload2 = "cmd.exe" ascii wide nocase
        $payload3 = "http://" ascii wide nocase
        $payload4 = "https://" ascii wide nocase
        $payload5 = "mshta" ascii wide nocase
    condition:
        1 of ($auto1, $auto2, $auto3, $auto4)
        and 1 of ($obj1, $obj2, $obj3, $obj4, $obj5)
        and 1 of ($payload1, $payload2, $payload3, $payload4, $payload5)
}
