#!/usr/bin/env python3
"""Writes files/ips.rules, the intrusion rules that ship with karamazov-ips.

Usage: python3 make_rules.py > files/ips.rules

The rules were written for this project from public descriptions of the faults; none is copied from another rule set.
What decides whether a rule may block ("drop"):

* It names a request that only an attack sends, such as a command where the device expects an address.
* The general rules for commands in web requests block only on the way to this network, and only where the command
  begins a value. Text about commands, as people write it, does not begin with a separator.
* Everything else only reports ("alert").
"""

from __future__ import annotations

import zlib

FIRST_SID = 4_466_000

IN = "any any -> $HOME_NET any"
OUT = "$HOME_NET any -> $EXTERNAL_NET any"
ANY = "any any -> any any"

SPACE = r"(?:\s|\+|\x24\x7b?IFS\x7d?|%20|%09|\x26){1,4}"
BREAK = r"(?:[\x3b|\x60\n]|\x26\x26|\x24\(|%0a|%3b|%7c|%60|%24%28|%26%26)"  # ends one command and begins another
OPTIONS = r"[\w\s.\/=:+%\x24{}\x22\x27&-]{0,60}"
BARE = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
WEB = r"(?:https?|ftp)(?::|%3a)(?:\/|%2f){2}"
# Each tool with what makes it fetch something. Text about a tool rarely looks like this.
FETCH = {
    "wget": rf"{SPACE}{OPTIONS}(?:{WEB}|{BARE}|[\w-]\.[a-z]{{2,8}}\/)",
    "curl": rf"{SPACE}{OPTIONS}(?:{WEB}|{BARE}|[\w-]\.[a-z]{{2,8}}\/)",
    "tftp": rf"{SPACE}(?:-[gclr]\b|{BARE})",
    "ftpget": rf"{SPACE}[^\n]{{0,80}}{BARE}",
}
BOX = rf"(?:\(|\/(?:usr\/)?bin\/|busybox{SPACE}){{0,3}}"
# Where a value begins in an address, a form or JSON, and the same part of the request without decoding.
START = {"http.uri;": r"[?&=\/]",
         "http.request_body;": r"(?:(?:^|&)[\w.%\[\]-]{0,40}=|\x22[\w.-]{1,40}\x22\s{0,3}:\s{0,3}\x22)"}
AS_SENT = {"http.uri;": "http.uri.raw;", "http.request_body;": "http.request_body;"}
GAP = r"(?:\s|\+|%20){0,8}"
# A value whose first word ends with a separator. Read before decoding, where a value cannot be confused with its text.
LEAD = r"[^&\s\x22<>+%\x60]{0,64}"
HARD = LEAD + r"(?:[\x3b|]|\x26\x26|%3b|%7c|%26%26)"
# A pasted text or script can begin like this too, so these count only with a program fetched from a bare address.
SOFT = LEAD + rf"(?:\x60|%60|\x24\(|%24%28|(?:\n|%0a){GAP}{BOX}(?:wget|curl|tftp|ftpget))"
# A value that is a script from its first word on, and fetches from a bare address.
SCRIPT = (rf"(?:\s|\+|%20){{0,4}}(?:cd{SPACE}(?:\/|%2f)|rm{SPACE}-|killall{SPACE}|(?:\/bin\/)?busybox{SPACE}|(?:\/bin\/)?(?:ba)?sh{SPACE}-c"
          rf"|\(?wget{SPACE}|\(?curl{SPACE}|\(?tftp{SPACE})")
RUN = r"(?:(?:\||%7c)(?:\s|\+|%20){0,4}(?:ba|a)?sh\b|chmod|\bsh\b|\.\/)"

# Services that collect logs and build output. They store whatever text comes, and log lines often quote the attacks that
# other servers saw. So the general rules leave out the bodies sent to exactly these addresses. The body alone decides
# nothing here: an attack has to call the page that has the fault.
COLLECTORS = "|".join((
    r"(?:\/[\w.*-]{1,80})?\/_bulk",  # Elasticsearch, OpenSearch
    r"\/loki\/api\/v1\/push", r"\/services\/collector(?:\/event|\/raw)?(?:\/1\.0)?", r"\/gelf",
    r"\/v1\/logs", r"\/api\/\d{1,9}\/(?:envelope|store)\/",  # OpenTelemetry, Sentry
    r"\/api\/v4\/jobs\/\d{1,12}\/trace"))  # GitLab
ELSEWHERE = rf'http.uri.raw; pcre:!"/^(?:{COLLECTORS})(?:\?[^\s]{{0,400}})?$/"; '


def outside_logs(tests: str) -> str:
    return (ELSEWHERE if "http.request_body;" in tests else "") + tests


# A command smuggled into a value of a device's settings page.
SMUGGLED = r"(?:[\x3b|\x60\n]|\x26\x26|\x24\(|\x24\x7b)"

rules: list[str] = []
numbers: dict[int, str] = {}


def rule(action: str, header: str, message: str, tests: str, kind: str = "web-application-attack",
         way: str = "flow:established,to_server; ") -> None:
    # The number comes from the rule's name, so it stays the same when rules are added or moved.
    sid = FIRST_SID + zlib.crc32(message.encode()) % 100_000
    if sid in numbers:
        raise SystemExit(f"two rules share a number, rename one: {message} / {numbers[sid]}")
    numbers[sid] = message
    rules.append(f'{action} {header} (msg:"KARAMAZOV {message}"; {way}{tests} classtype:{kind}; priority:1; sid:{sid}; rev:1;)')


def title(text: str) -> None:
    rules.append(f"\n# {text}")


def web(message: str, tests: str, action: str = "drop", header: str = ANY) -> None:
    rule(action, f"http {header}", message, tests)


def path(text: str, more: str = "") -> str:
    return f'http.uri; content:"{text}"; nocase;{" " + more if more else ""}'


def value(name: str, bad: str = SMUGGLED) -> str:
    """A command inside the setting `name` of a form, wherever the form is: in the address or the body."""
    return rf'pcre:"/[?&\x22]?{name}\x22?\s{{0,2}}[=:][^&]{{0,120}}{bad}/i";'


def device(message: str, page: str, name: str, body: bool = True, bad: str = SMUGGLED) -> None:
    form = 'http.request_body; url_decode; ' if body else ""
    web(message, f'{path(page)} {form}content:"{name}"; nocase; {value(name, bad)}')


def fetches(name: str, buffer: str) -> str:
    # The cheap test comes first: what follows the tool's name.
    decode = " url_decode;" if "body" in buffer else ""
    return rf'{buffer}{decode} content:"{name}"; nocase; pcre:"/^{FETCH[name]}/Ri";'


def smuggled(name: str, buffer: str, lead: str = HARD) -> str:
    bare = rf"[^\n]{{0,80}}{BARE}" if lead == SOFT else ""
    return (rf'{fetches(name, buffer)} pcre:"/{BREAK}{GAP}{BOX}{name}{bare}/i"; '
            rf'{AS_SENT[buffer]} pcre:"/{START[buffer]}{lead}/i";')


def general() -> None:
    title("Commands that fetch a program, in a web request to a device of this network")
    for name in FETCH:
        for place, buffer in (("a web address", "http.uri;"), ("a form value", "http.request_body;")):
            web(f"{name} command in {place}", outside_logs(smuggled(name, buffer)), header=IN)
            web(f"{name} from a bare address in {place}", outside_logs(smuggled(name, buffer, SOFT)), header=IN)
            web(f"script with {name} in {place}", outside_logs(rf'{fetches(name, buffer)} pcre:"/{START[buffer]}{SCRIPT}/i"; '
                rf'pcre:"/{name}[^\n]{{0,80}}{BARE}[^\n]{{0,240}}{RUN}/i";'), header=IN)
        web(f"{name} command in a request header",
            rf'{fetches(name, "http.header;")} pcre:"/(?:^|\n)[\w-]{{1,40}}:[^\n]{{0,200}}{BREAK}[^\n]{{0,200}}{name}/i";', header=IN)
    for name in ("wget", "curl"):
        for place, buffer in (("a web address", "http.uri;"), ("a form", "http.request_body;")):
            web(f"{name} from a bare address into a shell in {place}", outside_logs(rf'{fetches(name, buffer)} '
                rf'pcre:"/{name}[^\n]{{0,80}}{BARE}[^\n]{{0,120}}(?:\||%7c)(?:\s|\+|%20){{0,4}}(?:ba|a)?sh\b/i";'), header=IN)
    title("The same requests from a device of this network to the internet: the device attacks others")
    for name in FETCH:
        for place, buffer in (("a web address", "http.uri;"), ("a form value", "http.request_body;")):
            web(f"device sends a {name} command in {place}", outside_logs(smuggled(name, buffer)), "alert", OUT)


def routers() -> None:
    title("Routers, cameras, recorders and storage: commands in the settings pages")
    for message, page, name in (
        ("TP-Link Archer AX21 country (CVE-2023-1389)", "/locale", "country"),
        ("D-Link DIR-823X set_prohibiting (CVE-2025-29635)", "/goform/set_prohibiting", "macaddr"),
        ("D-Link ping page (CVE-2015-2051 family)", "/apply_sec.cgi", "ping_ipaddr"),
        ("D-Link diagnostic page", "/diagnostic.php", "dst"),
        ("Comtrend and D-Link ping page (CVE-2020-10173)", "/ping.cgi", "pingIpAddress"),
        ("Edimax camera time server (CVE-2025-1316)", "/camera-cgi/admin/param.cgi", "NTP_serverName"),
        ("Four-Faith router time setting (CVE-2024-12856)", "/apply.cgi", "adj_time_year"),
        ("GPON router diagnostics (CVE-2018-10562)", "/GponForm/diag_Form", "dest_host"),
        ("Boa router ping page", "/boaform/", "target_addr"),
        ("Linksys E-series (TheMoon)", "/tmUnblock.cgi", "ttcp_ip"),
        ("Linksys E-series other page (CVE-2025-34037)", "/hndUnblock.cgi", "ttcp_ip"),
        ("TOTOLINK command page (CVE-2025-8937)", "/boafrm/formSysCmd", "sysCmd"),
        ("ZTE ping page", "/manager_dev_ping_t.gch", "Host"),
        ("DrayTek Vigor login (CVE-2020-8515)", "/cgi-bin/mainfunction.cgi", "keyPath"),
        ("Zyxel firewall setup (CVE-2022-30525)", "/ztp/cgi-bin/handler", "mtu"),
        ("ASUS router apply page", "/apply.cgi", "SystemCmd"),
        ("Sunhillo and similar network tools (CVE-2021-36380)", "/cgi/networkDiag.cgi", "ipAddr"),
        ("Vitogate gateway (CVE-2023-45852)", "/cgi-bin/vitogate.cgi", "ipaddr"),
    ):
        device(message, page, name)
    for message, page, name in (
        ("TP-Link Archer AX21 country in the address (CVE-2023-1389)", "/locale", "country"),
        ("D-Link storage account page (CVE-2024-10914)", "/cgi-bin/account_mgr.cgi", "name"),
        ("GPON router diagnostics in the address (CVE-2018-10562)", "/GponForm/diag_Form", "dest_host"),
        ("Netgear WNAP320 board data (CVE-2016-1555)", "/boardData", "macAddress"),
        ("Tenda USB page (CVE-2020-10987)", "/goform/setUsbUnload", "deviceName"),
        ("AVTECH camera (CVE-2024-7029)", "/cgi-bin/supervisor/Factory.cgi", "brightness"),
        ("Zeroshell (CVE-2019-12725)", "/cgi-bin/kerbynet", "type"),
        ("Zyxel storage login (CVE-2020-9054)", "/adv,/cgi-bin/weblogin.cgi", "username"),
    ):
        device(message, page, name, body=False)
    web("TBK recorder command page (CVE-2024-3721)", path("/device.rsp", 'content:"___S_O_S_T_R_E_A_MAX___"; nocase;'))
    web("TBK recorder login by cookie (CVE-2018-9995)",
        path("/device.rsp", 'content:"cmd=list"; nocase; http.cookie; content:"uid=admin"; nocase;'))
    web("Netgear DGN command page", path("/setup.cgi", 'content:"todo=syscmd"; nocase; content:"cmd="; nocase;'))
    web("Netgear R series command in the address (CVE-2016-6277)", r'http.uri.raw; content:"/cgi-bin/|3b|"; nocase;')
    web("MVPower recorder shell page (CVE-2016-20016)",
        rf'http.uri; content:"/shell?"; startswith; pcre:"/^\/shell\?(?:cd{SPACE}\/|rm{SPACE}-|wget|curl|busybox|\/bin\/)/i";')
    web("Vacron camera command page", path("/board.cgi", rf'content:"cmd="; nocase; pcre:"/[?&]cmd={SCRIPT}/i";'))
    web("D-Link storage backdoor account (CVE-2024-3273)",
        path("/cgi-bin/nas_sharing.cgi", 'content:"user=messagebus"; nocase; content:"system="; nocase;'))
    web("D-Link command page (CVE-2013-7471 family)",
        path("/command.php", rf'http.request_body; content:"cmd="; nocase; pcre:"/cmd={SCRIPT}/i";'))
    web("D-Link settings with passwords (CVE-2018-19986 family)",
        path("/getcfg.php", 'http.request_body; content:"DEVICE.ACCOUNT"; nocase; content:"AUTHORIZED_GROUP"; nocase;'))
    web("D-Link HNAP command in the action (CVE-2015-2051)",
        r'http.header; content:"purenetworks.com/HNAP1/"; nocase; pcre:"/SOAPAction:[^\n]{0,200}HNAP1\/[^\n]{0,80}[\x60\x3b|]/i";')
    web("D-Link service page (CVE-2018-25115)",
        path("/service.cgi", rf'http.request_body; url_decode; content:"EVENT="; pcre:"/EVENT=[^\n]{{0,40}}[&\x3b|\x60]\s{{0,4}}{SCRIPT}/i";'))
    web("Huawei HG532 upgrade (CVE-2017-17215)",
        path("/DeviceUpgrade_1", 'http.request_body; content:"<NewStatusURL>"; nocase; '
             rf'pcre:"/<New(?:Status|Download)URL>[^<]{{0,40}}{SMUGGLED}/i";'))
    web("Realtek SDK port mapping (CVE-2014-8361)",
        rf'http.request_body; content:"<NewInternalClient>"; nocase; pcre:"/<NewInternalClient>[^<]{{0,60}}{SMUGGLED}/i";')
    web("Eir D1000 and Zyxel time server over TR-064 (CVE-2016-10372)",
        rf'http.request_body; content:"<NewNTPServer"; nocase; pcre:"/<NewNTPServer\d>[^<]{{0,60}}{SMUGGLED}/i";')
    web("Hikvision camera language (CVE-2021-36260)",
        path("/SDK/webLanguage", rf'http.request_body; content:"<language>"; pcre:"/<language>[^<]{{0,40}}{SMUGGLED}/i";'))
    web("TVT recorder built-in password (CVE-2024-14007)",
        'http.header; content:"Basic YWRtaW46ezEyMjEzQkQxLTY5QzctNDg2Mi04NDNELTI2MDUwMEQxREE0MH0";')
    web("TVT recorder block list page",
        path("/editBlackAndWhiteList", rf'http.request_body; content:"<ip"; pcre:"/>[^<]{{0,60}}{SMUGGLED}/i";'))
    web("GPON router login bypass (CVE-2018-10561)", path("/GponForm/", 'content:"?images/"; nocase;'))
    web("UniFi OS update service behind the login (CVE-2026-34910)",
        r'http.uri.raw; content:"/api/auth/validate-sso/"; nocase; pcre:"/validate-sso\/[^?]{0,40}(?:%2f|%2e|\.\.\/)/i";')
    rule("drop", f"tcp {IN}", "Zyxel web server command in the path (CVE-2025-7673)",
         'content:"/bin/zhttpd/"; pcre:"/^GET [^\\n]{0,40}\\/bin\\/zhttpd\\/[^\\n]{0,40}(?:wget|curl|\\x24\\{IFS)/";', "attempted-admin")
    rule("drop", f"tcp {IN}", "camera time server in binary messages (CVE-2024-4582 family)",
         rf'content:"<ntp_cfg ntp_srv=|22|"; pcre:"/ntp_srv=\x22[^\x22]{{0,60}}{SMUGGLED}/";', "attempted-admin")
    rule("drop", "udp any any -> any 9034", "Realtek SDK test service (CVE-2021-35394)",
         rf'content:"orf|3b|"; startswith; pcre:"/^orf\x3b[^\n]{{0,200}}(?:wget|curl|tftp|killall|\/bin\/)/";', "attempted-admin", "")
    rule("drop", "udp any any -> any 9999", "ASUS infosvr command without login (CVE-2014-9583, CVE-2018-6000)",
         'content:"|0c 15 33 00|"; startswith;', "attempted-admin", "")
    rule("drop", "udp any any -> any 53413", "Netis backdoor", 'content:"AAAAAAAAnetcore"; startswith;', "attempted-admin", "")
    rule("drop", "udp any any -> any 53413", "Netis backdoor command",
         r'content:"AA|00 00|AAAA"; startswith; pcre:"/^.{8}\s{0,4}(?:cd |wget|busybox|\/bin\/)/";', "attempted-admin", "")
    rule("drop", "udp any any -> any [500,4500]", "Zyxel firewall command in IKE (CVE-2023-28771)",
         r'content:"|22 3b|bash -c |22|"; ', "attempted-admin", "")
    rule("drop", f"tcp {IN[:-3]}[1024:]", "KGUARD recorder command", 'content:"TCP_MSGHEAD_CMD"; startswith;', "attempted-admin")


def servers() -> None:
    title("Servers and web applications")
    web("DjVu file sent as a picture (GitLab, CVE-2021-22205)",
        'http.request_body; content:"AT&TFORM"; content:"image/jpeg"; nocase;')
    web("Log4j lookup (CVE-2021-44228) in a header",
        r'http.header; content:"${jndi:"; nocase; pcre:"/\x24\{jndi:(?:ldaps?|rmi|dns|iiop|corba|nis|nds|https?):/i";')
    web("Log4j lookup (CVE-2021-44228) in an address",
        path("${jndi:", r'pcre:"/\x24\{jndi:(?:ldaps?|rmi|dns|iiop|corba|nis|nds|https?):/i";'))
    web("Log4j lookup (CVE-2021-44228) in a body",
r'http.request_body; url_decode; content:"${jndi:"; nocase; pcre:"/\x24\{jndi:(?:ldaps?|rmi|dns|iiop|corba|nis|nds):/i";',
        header=IN)
    for where, buffer in (("a header", "http.header;"), ("an address", "http.uri;"), ("a body", "http.request_body; url_decode;")):
        web(f"hidden Log4j lookup (CVE-2021-44228) in {where}",
            rf'{buffer} content:"${{"; pcre:"/\x24\{{(?:\x24\{{[^\x7d]{{0,24}}:-?j\x7d|j)(?:\x24\{{[^\x7d]{{0,24}}:-?n\x7d|n)'
            r'(?:\x24\{[^\x7d]{0,24}:-?d\x7d|d)(?:\x24\{[^\x7d]{0,24}:-?i\x7d|i)(?:\x24\{[^\x7d]{0,24}:-?:\x7d|:)(?:\x24\{|l|r|d)/i";',
            header=IN)
    web("Shellshock (CVE-2014-6271)", r'http.header; content:"() {"; pcre:"/:\s{0,4}\(\)\s{1,4}\{[^\n]{0,80}\x3b/";')
    web("Spring4Shell (CVE-2022-22965)", 'http.request_body; url_decode; content:"class.module.classLoader."; nocase;')
    web("Spring4Shell (CVE-2022-22965) in an address", path("class.module.classLoader."))
    web("Spring Cloud Function (CVE-2022-22963)",
        r'http.header; content:"spring.cloud.function.routing-expression:"; nocase; content:"java.lang."; nocase;')
    for where, buffer in (("a header", "http.header;"), ("an address", "http.uri;"), ("a body", "http.request_body; url_decode;")):
        web(f"Java command expression in {where} (Struts, Confluence and others)",
            rf'{buffer} content:"java.lang."; nocase; '
            r'pcre:"/(?:[\x24%#*]\{|#_memberAccess|T\()[^\n]{0,400}java\.lang\.(?:Runtime|ProcessBuilder)/i";', header=IN)
    web("Gremlin script starts a program (CVE-2024-27348)",
        path("/gremlin", 'http.request_body; content:"java.lang.ProcessBuilder"; nocase;'), header=IN)
    web("XWiki search runs a script (CVE-2025-24893)", path("/SolrSearch", 'content:"{{groovy"; nocase;'))
    web("ThinkPHP call of any function (CVE-2018-20062)",
        path("call_user_func_array", r'pcre:"/(?:invokefunction|think)/i"; content:"vars["; nocase;'))
    web("PHPUnit test page (CVE-2017-9841)", path("/phpunit/src/Util/PHP/eval-stdin.php"))
    web("PHP-CGI options in the address (CVE-2024-4577, CVE-2012-1823)",
        path("allow_url_include", 'content:"auto_prepend_file"; nocase;'))
    web("PHP code in a request header", r'http.header; content:"<?php"; nocase; pcre:"/(?:system|exec|shell_exec|passthru|eval)\s{0,4}\(/i";')
    web("PHP development backdoor (Zerodium)", 'http.header; content:"User-Agentt:"; nocase; content:"zerodium"; nocase;')
    web("React server functions (CVE-2025-55182)",
        'http.header; content:"Next-Action:"; nocase; http.request_body; content:"constructor:constructor";')
    web("Apache path traversal to a shell (CVE-2021-41773, CVE-2021-42013)",
        r'http.uri.raw; content:"/cgi-bin/"; nocase; content:"/bin/"; nocase; pcre:"/(?:\.%2e|%2e%2e|%2e\.|%%32%65)/i";')
    web("Citrix path traversal (CVE-2019-19781)", 'http.uri.raw; content:"/vpn/../vpns/"; nocase;')
    web("F5 path parameter (CVE-2020-5902)", 'http.uri.raw; content:"/tmui/login.jsp/..|3b|/"; nocase;')
    web("F5 command service without login (CVE-2022-1388)",
        path("/mgmt/tm/util/bash", r'http.header; content:"X-F5-Auth-Token"; nocase; pcre:"/Connection:[^\n]{0,80}X-F5-Auth-Token/i";'))
    web("Fortinet path traversal (CVE-2018-13379)", 'http.uri.raw; content:"/remote/fgt_lang?lang=/../"; nocase;')
    web("Ivanti path traversal (CVE-2023-46805)", 'http.uri.raw; content:"/api/v1/totp/user-backup-code/../"; nocase;')
    web("PAN-OS session file (CVE-2024-3400)", 'http.cookie; content:"SESSID=/../"; nocase;')
    web("WebLogic program start (CVE-2017-10271)",
        path("/wls-wsat/", 'http.request_body; content:"java.lang.ProcessBuilder"; nocase;'))
    web("Hadoop job from the internet", path("/ws/v1/cluster/apps/new-application"), "alert",
        "$EXTERNAL_NET any -> $HOME_NET any")
    web("Docker service open to the internet", r'http.uri; pcre:"/^\/(?:v[\d.]{1,6}\/)?containers\/(?:json|create)/"; content:"/containers/";',
        "alert", "$EXTERNAL_NET any -> $HOME_NET [2375,2376,4243]")
    web("password file in an address", 'http.uri; content:"etc/passwd"; nocase; http.uri.raw; content:"..";', "alert", IN)
    rule("drop", "tcp any any -> any 61616", "ActiveMQ class loading (CVE-2023-46604)",
         'content:"ClassPathXmlApplicationContext"; content:"http"; distance:0; within:16;', "attempted-admin")
    rule("drop", "tcp any any -> any [6667,6697]", "UnrealIRCd backdoor (CVE-2010-2075)",
         'content:"AB|3b|"; startswith;', "attempted-admin")
    rule("drop", "tcp $EXTERNAL_NET any -> $HOME_NET 8021", "FreeSWITCH runs a program (CVE-2019-19492)",
         r'content:"api system "; pcre:"/(?:^|\n)api system /";', "attempted-admin")
    rule("drop", "tcp any any -> $HOME_NET 5555", "Android debugging shell fetches a program",
         r'content:"OPEN"; content:"shell:"; distance:0; pcre:"/shell:[^\x00]{0,200}(?:wget|curl|busybox|tftp)/";', "attempted-admin")
    rule("drop", "tcp $EXTERNAL_NET any -> $HOME_NET 6379", "Redis is told to write into a system folder",
         r'content:"config"; nocase; content:"dir"; nocase; distance:0; pcre:"/(?:\/var\/spool\/cron|\/etc\/cron|\/root\/\.ssh)/";', "attempted-admin")


def windows() -> None:
    title("Windows services")
    rule("drop", "tcp any any -> any 445", "EternalBlue (MS17-010)",
         'content:"|ff|SMB|32|"; offset:4; depth:5; content:"|0e 00|"; offset:65; depth:2;', "attempted-admin")
    rule("drop", "tcp any any -> any 445", "SMBGhost (CVE-2020-0796)",
         'content:"|fc|SMB"; offset:4; depth:4; content:"|ff ff ff ff|"; offset:16; depth:4;', "attempted-admin")
    rule("drop", "tcp any any -> any 3389", "BlueKeep channel (CVE-2019-0708)",
         'content:"|03 00|"; startswith; content:"MS_T120|00|"; nocase;', "attempted-admin")


def bots() -> None:
    title("Bots: logins on open telnet services, and programs that they fetch")
    rule("drop", "tcp any any -> $HOME_NET [23,2323]", "bot looks for a shell on a telnet service",
         r'content:"/bin/busybox "; pcre:"/\/bin\/busybox [A-Z]{4,12}\r?\n/";', "trojan-activity")
    rule("alert", "tcp $HOME_NET any -> $EXTERNAL_NET [23,2323]", "device breaks into telnet services",
         r'content:"/bin/busybox "; pcre:"/\/bin\/busybox [A-Z]{4,12}\r?\n/";', "trojan-activity")
    address = r'http.host; pcre:"/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?$/";'
    for tool in ("Wget", "curl"):
        web(f"device fetches a bot built for its processor with {tool}",
            rf'http.header; content:"User-Agent: {tool}"; nocase; {address} '
            r'http.uri; pcre:"/^\/[\w.\/-]{0,60}[.\/_-](?:mips|mipsel|mpsl|arm|arm[4-7]l?|armv[4-7]l?|sh4|m68k|spc|sparc|ppc|powerpc'
            r'|i[4-6]86|x86|x86_64|arc)$/i";', "drop", OUT)
        web(f"device fetches a script from a bare address with {tool}",
            rf'http.header; content:"User-Agent: {tool}"; nocase; {address} http.uri; pcre:"/\.sh$/i";', "alert", OUT)
    rule("alert", "http $HOME_NET any -> $EXTERNAL_NET any", "a web server of yours answers with the rights of root",
         r'content:"uid=0("; pcre:"/uid=0\([a-z]{1,16}\) gid=0\([a-z]{1,16}\)/";', "successful-admin", "flow:established,to_client; ")


def main() -> None:
    print("# Intrusion rules of karamazov-ips. Written by make_rules.py; change that file, not this one.\n"
          "# SPDX-License-Identifier: BSD-2-Clause", end="")
    for part in (general, routers, servers, windows, bots):
        part()
    print("\n".join(["", *rules]))


if __name__ == "__main__":
    main()
