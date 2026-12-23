// A small iptables model: parse commands, then send test packets through the rules.
// shortcut: only the filter table and the matches taught in the course; extend OPT when a new task needs more.
const IPT = (() => {
  const CH = ["INPUT", "OUTPUT", "FORWARD"], TG = ["ACCEPT", "DROP", "REJECT", "LOG"];
  const PORTS = { http: 80, https: 443, ssh: 22, domain: 53, telnet: 23, ftp: 21, smtp: 25, mysql: 3306 };
  const OPT = { "-A": "A", "--append": "A", "-I": "I", "--insert": "I", "-P": "P", "--policy": "P", "-F": "F", "--flush": "F", "-X": "X", "-Z": "X", "-L": "X", "-S": "X", "-D": "D", "--delete": "D",
    "-p": "p", "--protocol": "p", "--proto": "p", "-s": "s", "--source": "s", "--src": "s", "-d": "d", "--destination": "d", "--dst": "d", "-i": "i", "--in-interface": "i", "-o": "o", "--out-interface": "o",
    "-j": "j", "--jump": "j", "--dport": "dport", "--destination-port": "dport", "--sport": "sport", "--source-port": "sport", "--dports": "dport", "--sports": "sport", "--ports": "bad",
    "-m": "m", "--match": "m", "--state": "st", "--ctstate": "st", "--icmp-type": "icmp", "--syn": "syn", "-t": "t", "--table": "t" };
  const IGNORED_WITH_VALUE = ["--comment", "--limit", "--limit-burst", "--log-prefix", "--log-level", "--reject-with"];
  const ip = a => { const p = a.split("."); return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && +x < 256) ? p.reduce((n, x) => n * 256 + +x, 0) : null; };
  const cidr = a => { const [h, m = "32"] = a.split("/"); const n = ip(h); if (n === null) return null;
    const bits = /^\d+$/.test(m) && +m <= 32 ? +m : ip(m) !== null ? ip(m).toString(2).replace(/0+$/, "").length * (ip(m) > 0) : null;
    return bits === null ? null : { n, size: 2 ** (32 - bits) }; };
  const inNet = (a, c) => Math.floor(ip(a) / c.size) === Math.floor(c.n / c.size);
  const port = x => /^\d+$/.test(x) && +x < 65536 ? +x : PORTS[x] ?? null;

  function parse(text) {
    const fw = { policy: { INPUT: "ACCEPT", OUTPUT: "ACCEPT", FORWARD: "ACCEPT" }, rules: { INPUT: [], OUTPUT: [], FORWARD: [] } }, errors = [];
    let count = 0;
    text.replace(/\\\r?\n/g, " ").split(/\r?\n/).forEach((raw, i) => {
      const line = raw.replace(/(^|\s)#.*$/, "").replace(/[–—]/g, "--").trim().replace(/^[$#]\s*/, "");
      if (!line || /^(sudo\s+)?(iptables-save|netfilter-persistent|service|systemctl|apt)\b/.test(line)) return;
      const err = (ru, en) => { throw [i + 1, [ru, en]]; };
      try {
        const t = line.match(/"[^"]*"|'[^']*'|\S+/g); if (t[0] === "sudo") t.shift();
        if (t.shift() !== "iptables") err("Команда должна начинаться с iptables (строчными буквами).", "The command must start with iptables (lower case).");
        const r = { state: null, mods: [] }; let act, chain, pos = 1, neg = false;
        while (t.length) {
          let o = t.shift(), k;
          if (o === "!") { neg = true; continue; }
          if (IGNORED_WITH_VALUE.includes(o)) { t.shift(); continue; }
          k = OPT[o];
          if (!k || k === "bad") err(`Неизвестный параметр «${o}».`, `Unknown option "${o}".`);
          const val = () => { if (!t.length || (/^-/.test(t[0]))) err(`После ${o} нет значения.`, `${o} has no value.`); return t.shift(); };
          if ("AIPFXD".includes(k) && k.length === 1) {
            act = k;
            if (k === "F" || k === "X") { if (t[0] && !t[0].startsWith("-")) chain = t.shift(); if (k === "X") t.length = 0; }
            else { chain = val(); if (k === "I" && /^\d+$/.test(t[0] || "")) pos = +t.shift(); if (k === "P") r.j = val(); }
            if (k !== "X" && chain && !CH.includes(chain)) err(`Нет цепочки «${chain}». Есть INPUT, OUTPUT, FORWARD (заглавными).`, `There is no chain "${chain}". Use INPUT, OUTPUT or FORWARD (upper case).`);
          } else if (k === "syn") r.state = ["NEW"], r.syn = true;
          else if (k === "t") { if (val() !== "filter") err("Тренажёр поддерживает только таблицу filter.", "This trainer supports only the filter table."); }
          else if (k === "m") r.mods.push(val());
          else {
            const v = val();
            if (k === "p") { if (!["tcp", "udp", "icmp", "all"].includes(v)) err(`Неизвестный протокол «${v}».`, `Unknown protocol "${v}".`); r.p = { v, neg }; }
            else if (k === "s" || k === "d") { const c = cidr(v); if (!c) err(`Неверный адрес «${v}».`, `Invalid address "${v}".`); r[k] = { v: c, neg }; }
            else if (k === "i" || k === "o") r[k] = { v, neg };
            else if (k === "j") r.j = v;
            else if (k === "st") { r.state = v.split(","); const b = r.state.find(x => !["NEW", "ESTABLISHED", "RELATED", "INVALID"].includes(x)); if (b !== undefined) err(`Неизвестное состояние «${b}». Пиши без пробелов: ESTABLISHED,RELATED.`, `Unknown state "${b}". Write without spaces: ESTABLISHED,RELATED.`); r.stOpt = o; }
            else if (k === "icmp") r.icmp = v === "8" ? "echo-request" : v === "0" ? "echo-reply" : v;
            else {
              if (/s$/.test(o) && !r.mods.includes("multiport")) err(`Для ${o} нужен -m multiport.`, `${o} needs -m multiport.`);
              if (/,/.test(v) && !/s$/.test(o)) err(`Несколько портов: -m multiport --dports ${v}.`, `For several ports use -m multiport --dports ${v}.`);
              r[k] = { neg, v: v.split(",").map(x => { const [a, b = a] = x.split(":").map(port); if (a === null || b === null) err(`Неверный порт «${x}».`, `Invalid port "${x}".`); return [a, b]; }) };
            }
          }
          neg = false;
        }
        if (!act) err("Нет действия: -A, -I, -P или -F.", "No action: use -A, -I, -P or -F.");
        if (act === "D") err("Тренажёр не поддерживает -D. Просто убери строку.", "This trainer does not support -D. Just remove the line.");
        count++;
        if (act === "X") return;
        if (act === "F") { (chain ? [chain] : CH).forEach(c => fw.rules[c] = []); return; }
        if (act === "P") { if (!["ACCEPT", "DROP"].includes(r.j)) err("Политика может быть только ACCEPT или DROP.", "A policy can only be ACCEPT or DROP."); fw.policy[chain] = r.j; return; }
        if (!r.j) err("Нет действия -j (ACCEPT, DROP, REJECT, LOG).", "The -j target is missing (ACCEPT, DROP, REJECT, LOG).");
        if (!TG.includes(r.j)) err(`Неизвестное действие «${r.j}». Пиши заглавными: ACCEPT, DROP.`, `Unknown target "${r.j}". Use upper case: ACCEPT, DROP.`);
        if ((r.dport || r.sport || r.syn) && !["tcp", "udp"].includes(r.p?.v)) err("Порт работает только вместе с -p tcp или -p udp.", "A port needs -p tcp or -p udp.");
        if (r.stOpt && !r.mods.includes(r.stOpt === "--ctstate" ? "conntrack" : "state")) err(r.stOpt === "--ctstate" ? "Перед --ctstate нужен -m conntrack." : "Перед --state нужен -m state.", r.stOpt === "--ctstate" ? "--ctstate needs -m conntrack." : "--state needs -m state.");
        if (r.icmp && r.p?.v !== "icmp") err("--icmp-type требует -p icmp.", "--icmp-type needs -p icmp.");
        if (chain === "INPUT" && r.o) err("В INPUT нельзя указать -o: пакет уже пришёл.", "INPUT cannot use -o: the packet has already arrived.");
        if (chain === "OUTPUT" && r.i) err("В OUTPUT нельзя указать -i: пакет выходит.", "OUTPUT cannot use -i: the packet is leaving.");
        act === "A" ? fw.rules[chain].push(r) : fw.rules[chain].splice(pos - 1, 0, r);
      } catch (e) { if (!Array.isArray(e)) throw e; errors.push(e); }
    });
    return { fw, errors, count };
  }

  // Returns the target of the first rule that matches the packet, or null.
  function hit(fw, k) {
    const x = (c, test) => !c || test(c.v) !== c.neg;
    const inP = (l, n) => l.some(([a, b]) => n >= a && n <= b);
    for (const r of fw.rules[k.chain]) {
      if (r.j === "LOG") continue;
      if (x(r.p, v => v === "all" || v === k.p) && x(r.s, v => inNet(k.s, v)) && x(r.d, v => inNet(k.d, v)) && x(r.i, v => v === k.i) && x(r.o, v => v === k.o)
        && x(r.dport, v => inP(v, k.dp)) && x(r.sport, v => inP(v, k.sp ?? 50000)) && (!r.state || r.state.includes(k.st)) && (!r.icmp || r.icmp === k.icmp)) return r.j;
    }
    return null;
  }
  // Returns "rule" or "policy" when the packet passes and "" when it is dropped.
  const send = (fw, k) => { const j = hit(fw, k); return j ? j === "ACCEPT" ? "rule" : "" : fw.policy[k.chain] === "ACCEPT" ? "policy" : ""; };

  // An allowed packet counts only if a rule allows it: an open policy must not earn points.
  // want: 1 allowed by a rule, 0 dropped, 2 passes either by a rule or by the policy,
  // 3 no rule allows it, 4 no rule blocks it, "DROP" or "REJECT" a rule with exactly this target.
  // Returns the score out of 20 plus the result of every requirement.
  function check(sc, text) {
    const { fw, errors, count } = parse(text);
    const ok = (w, k) => { const j = hit(fw, k), p = send(fw, k); return typeof w === "string" ? j === w : w === 4 ? !["DROP", "REJECT"].includes(j) : w === 3 ? j !== "ACCEPT" : w === 2 ? !!p : p === (w ? "rule" : ""); };
    const res = sc.req.map(r => ({ t: r.t, opt: r.opt, ok: count > 0 && r.k.every(([want, pk]) => ok(want, { chain: "INPUT", p: "tcp", s: "8.8.8.8", d: sc.ip, i: "eth0", o: "eth0", st: "NEW", ...pk })) }));
    const main = res.filter(r => !r.opt), good = main.filter(r => r.ok).length;
    return { errors, res, score: Math.max(0, Math.round(20 * good / main.length) - errors.length) };
  }
  return { parse, send, check };
})();

const EST = { t: ["Ответы на уже открытые соединения проходят (ESTABLISHED,RELATED)", "Replies to existing connections pass (ESTABLISHED,RELATED)"], k: [[1, { dp: 50000, sp: 443, st: "ESTABLISHED" }]] };
const DENY = { t: ["Остальные входящие соединения запрещены по умолчанию", "All other incoming connections are denied by default"], k: [[0, { dp: 3389 }], [0, { dp: 8080 }], [0, { p: "udp", dp: 161 }]] };
const LO = { opt: 1, t: ["Локальный интерфейс lo разрешён (хорошая практика)", "The loopback interface lo is allowed (good practice)"], k: [[1, { i: "lo", s: "127.0.0.1", d: "127.0.0.1", dp: 5432 }]] };
const BASE = `iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n`;
const DROP = `iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT\n`;

const SCEN = [
  { id: "v0", ip: "192.168.1.100", t: ["Вариант 0: веб-сервер", "Version 0: web server"],
    q: ["У компании Linux-сервер 192.168.1.100. Он предоставляет веб-сервисы и допускает удалённое администрирование.\n1. По умолчанию сервер не принимает незапрошенные входящие соединения.\n2. Веб доступен из любой внешней сети по HTTP (80) и HTTPS (443).", "A company operates a Linux server with IP address 192.168.1.100. It provides web services and allows remote administration.\n1. The server must not accept unsolicited incoming connections by default.\n2. Web services must be accessible from any external network through HTTP (80) and HTTPS (443)."],
    note: ["Удалённое администрирование есть в описании, но не в списке требований. Не потеряй его: добавь SSH (22). Если в билете указана сеть администраторов, ограничь SSH ею через -s.", "Remote administration is in the scenario but not in the list of requirements. Do not lose it: add SSH (22). If your version names an admin network, limit SSH to it with -s."],
    req: [DENY, EST, { t: ["HTTP (80) доступен всем", "HTTP (80) is open to everyone"], k: [[1, { dp: 80 }]] }, { t: ["HTTPS (443) доступен всем", "HTTPS (443) is open to everyone"], k: [[1, { dp: 443 }]] }, { t: ["Удалённое администрирование по SSH (22) из сети компании", "Remote administration by SSH (22) from the company network"], k: [[1, { dp: 22, s: "192.168.1.10" }]] }, LO],
    sol: DROP + BASE + `iptables -A INPUT -p tcp -d 192.168.1.100 --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -d 192.168.1.100 --dport 443 -j ACCEPT
iptables -A INPUT -p tcp -d 192.168.1.100 --dport 22 -j ACCEPT` },
  { id: "admin", ip: "192.168.1.100", t: ["SSH только для администраторов", "SSH for administrators only"],
    q: ["Сервер 192.168.1.100.\n1. По умолчанию входящие запрещены.\n2. HTTP и HTTPS открыты всем.\n3. SSH (22) разрешён только из сети администраторов 192.168.10.0/24.", "Server 192.168.1.100.\n1. Incoming traffic is denied by default.\n2. HTTP and HTTPS are open to everyone.\n3. SSH (22) is allowed only from the admin network 192.168.10.0/24."],
    req: [DENY, EST, { t: ["HTTP и HTTPS открыты всем", "HTTP and HTTPS are open to everyone"], k: [[1, { dp: 80 }], [1, { dp: 443 }]] }, { t: ["SSH разрешён из 192.168.10.0/24", "SSH is allowed from 192.168.10.0/24"], k: [[1, { dp: 22, s: "192.168.10.7" }]] }, { t: ["SSH из других сетей закрыт", "SSH from other networks is closed"], k: [[0, { dp: 22 }], [0, { dp: 22, s: "192.168.11.7" }]] }, LO],
    sol: DROP + BASE + `iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A INPUT -p tcp -s 192.168.10.0/24 --dport 22 -j ACCEPT` },
  { id: "dns", ip: "10.0.0.53", t: ["DNS-сервер", "DNS server"],
    q: ["DNS-сервер 10.0.0.53.\n1. По умолчанию входящие запрещены.\n2. DNS (53, UDP и TCP) доступен только сети 10.0.0.0/24.\n3. SSH разрешён только с узла 10.0.0.5.\n4. Ping (ICMP echo-request) разрешён только из сети 10.0.0.0/24.", "DNS server 10.0.0.53.\n1. Incoming traffic is denied by default.\n2. DNS (53, UDP and TCP) is available only to 10.0.0.0/24.\n3. SSH is allowed only from host 10.0.0.5.\n4. Ping (ICMP echo-request) is allowed only from 10.0.0.0/24."],
    req: [DENY, EST, { t: ["DNS по UDP из локальной сети", "DNS over UDP from the LAN"], k: [[1, { p: "udp", dp: 53, s: "10.0.0.20" }], [0, { p: "udp", dp: 53 }]] }, { t: ["DNS по TCP из локальной сети", "DNS over TCP from the LAN"], k: [[1, { dp: 53, s: "10.0.0.20" }], [0, { dp: 53 }]] }, { t: ["SSH только с 10.0.0.5", "SSH only from 10.0.0.5"], k: [[1, { dp: 22, s: "10.0.0.5" }], [0, { dp: 22, s: "10.0.0.6" }]] }, { t: ["Ping только из локальной сети", "Ping only from the LAN"], k: [[1, { p: "icmp", icmp: "echo-request", s: "10.0.0.20" }], [0, { p: "icmp", icmp: "echo-request" }]] }, LO],
    sol: DROP + BASE + `iptables -A INPUT -p udp -s 10.0.0.0/24 --dport 53 -j ACCEPT
iptables -A INPUT -p tcp -s 10.0.0.0/24 --dport 53 -j ACCEPT
iptables -A INPUT -p tcp -s 10.0.0.5 --dport 22 -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-request -s 10.0.0.0/24 -j ACCEPT` },
  { id: "block", ip: "192.168.1.25", t: ["Почтовый сервер и вредная сеть", "Mail server and a hostile network"],
    q: ["Почтовый сервер 192.168.1.25.\n1. По умолчанию входящие запрещены.\n2. Порты 25, 587 и 993 открыты всем.\n3. Сеть 203.0.113.0/24 атакует сервер: заблокируйте её полностью, даже для почты.", "Mail server 192.168.1.25.\n1. Incoming traffic is denied by default.\n2. Ports 25, 587 and 993 are open to everyone.\n3. The network 203.0.113.0/24 is attacking the server: block it completely, even for mail."],
    note: ["Порядок решает всё: правило DROP для вредной сети должно стоять раньше разрешающих. iptables останавливается на первом совпадении.", "Order is everything: the DROP rule for the hostile network must come before the allow rules. iptables stops at the first match."],
    req: [DENY, EST, { t: ["Почтовые порты открыты", "Mail ports are open"], k: [[1, { dp: 25 }], [1, { dp: 587 }], [1, { dp: 993 }]] }, { t: ["203.0.113.0/24 заблокирована и для почты", "203.0.113.0/24 is blocked for mail too"], k: [[0, { dp: 25, s: "203.0.113.9" }], [0, { dp: 993, s: "203.0.113.200" }]] }, LO],
    sol: DROP + `iptables -A INPUT -s 203.0.113.0/24 -j DROP\n` + BASE + `iptables -A INPUT -p tcp -m multiport --dports 25,587,993 -j ACCEPT` },
  { id: "db", ip: "192.168.1.60", t: ["Сервер базы данных", "Database server"],
    q: ["Сервер MySQL 192.168.1.60.\n1. По умолчанию входящие запрещены.\n2. MySQL (3306) доступен только веб-серверу 192.168.1.50.\n3. SSH разрешён только администратору 192.168.1.10.", "MySQL server 192.168.1.60.\n1. Incoming traffic is denied by default.\n2. MySQL (3306) is available only to the web server 192.168.1.50.\n3. SSH is allowed only from the administrator host 192.168.1.10."],
    req: [DENY, EST, { t: ["MySQL доступен веб-серверу", "MySQL is open to the web server"], k: [[1, { dp: 3306, s: "192.168.1.50" }]] }, { t: ["MySQL закрыт для остальных", "MySQL is closed to others"], k: [[0, { dp: 3306 }], [0, { dp: 3306, s: "192.168.1.51" }]] }, { t: ["SSH только с 192.168.1.10", "SSH only from 192.168.1.10"], k: [[1, { dp: 22, s: "192.168.1.10" }], [0, { dp: 22, s: "192.168.1.50" }]] }, LO],
    sol: DROP + BASE + `iptables -A INPUT -p tcp -s 192.168.1.50 --dport 3306 -j ACCEPT
iptables -A INPUT -p tcp -s 192.168.1.10 --dport 22 -j ACCEPT` },
  { id: "egress", ip: "192.168.1.100", t: ["Контроль исходящего трафика", "Controlling outgoing traffic"],
    q: ["Сервер 192.168.1.100.\n1. По умолчанию запрещены и входящие, и исходящие соединения.\n2. Снаружи доступен только HTTPS (443).\n3. Сервер сам может обращаться только к DNS (UDP 53) и HTTPS (443).", "Server 192.168.1.100.\n1. Both incoming and outgoing connections are denied by default.\n2. Only HTTPS (443) is reachable from outside.\n3. The server itself may only contact DNS (UDP 53) and HTTPS (443)."],
    note: ["Когда OUTPUT = DROP, правило ESTABLISHED,RELATED нужно и в OUTPUT, иначе сервер не сможет ответить клиентам.", "When OUTPUT is DROP, the ESTABLISHED,RELATED rule is needed in OUTPUT too, otherwise the server cannot answer its clients."],
    req: [DENY, { t: ["HTTPS открыт снаружи", "HTTPS is open from outside"], k: [[1, { dp: 443 }], [0, { dp: 80 }]] }, { t: ["Ответы проходят в обе стороны", "Replies pass in both directions"], k: [[1, { dp: 50000, sp: 443, st: "ESTABLISHED" }], [1, { chain: "OUTPUT", s: "192.168.1.100", d: "8.8.8.8", dp: 50000, sp: 443, st: "ESTABLISHED" }]] }, { t: ["Исходящие DNS и HTTPS разрешены", "Outgoing DNS and HTTPS are allowed"], k: [[1, { chain: "OUTPUT", p: "udp", s: "192.168.1.100", d: "8.8.8.8", dp: 53 }], [1, { chain: "OUTPUT", s: "192.168.1.100", d: "8.8.8.8", dp: 443 }]] }, { t: ["Прочие исходящие запрещены", "Other outgoing traffic is denied"], k: [[0, { chain: "OUTPUT", s: "192.168.1.100", d: "8.8.8.8", dp: 25 }], [0, { chain: "OUTPUT", s: "192.168.1.100", d: "8.8.8.8", dp: 4444 }]] }, LO],
    sol: `iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP\n` + BASE + `iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT` },
  { id: "router", ip: "192.168.20.10", t: ["Linux как маршрутизатор", "Linux as a router"],
    q: ["Linux-маршрутизатор: eth0 — интернет, eth1 — локальная сеть 192.168.10.0/24, eth2 — DMZ с веб-сервером 192.168.20.10.\n1. Транзитный трафик по умолчанию запрещён.\n2. Локальная сеть может выходить в интернет по 80 и 443.\n3. Из интернета доступен только веб-сервер (80, 443).\n4. Ответные пакеты разрешены.", "A Linux router: eth0 is the internet, eth1 is the LAN 192.168.10.0/24, eth2 is a DMZ with web server 192.168.20.10.\n1. Forwarded traffic is denied by default.\n2. The LAN may reach the internet on ports 80 and 443.\n3. Only the web server (80, 443) is reachable from the internet.\n4. Reply packets are allowed."],
    note: ["Трафик проходит ЧЕРЕЗ устройство, поэтому нужна цепочка FORWARD, а не INPUT.", "The traffic passes THROUGH the device, so use the FORWARD chain, not INPUT."],
    req: [{ t: ["Транзит по умолчанию запрещён", "Forwarding is denied by default"], k: [[0, { chain: "FORWARD", dp: 3389, d: "192.168.10.5", i: "eth0", o: "eth1" }], [0, { chain: "FORWARD", dp: 80, d: "192.168.10.5", i: "eth0", o: "eth1" }]] }, { t: ["Локальная сеть выходит в веб", "The LAN can reach the web"], k: [[1, { chain: "FORWARD", s: "192.168.10.5", d: "8.8.8.8", dp: 443, i: "eth1", o: "eth0" }], [1, { chain: "FORWARD", s: "192.168.10.5", d: "8.8.8.8", dp: 80, i: "eth1", o: "eth0" }], [0, { chain: "FORWARD", s: "192.168.10.5", d: "8.8.8.8", dp: 25, i: "eth1", o: "eth0" }]] }, { t: ["Веб-сервер в DMZ доступен по 80 и 443", "The DMZ web server is reachable on 80 and 443"], k: [[1, { chain: "FORWARD", dp: 80, i: "eth0", o: "eth2" }], [1, { chain: "FORWARD", dp: 443, i: "eth0", o: "eth2" }], [0, { chain: "FORWARD", dp: 22, i: "eth0", o: "eth2" }]] }, { t: ["Ответы проходят", "Replies pass"], k: [[1, { chain: "FORWARD", d: "192.168.10.5", sp: 443, dp: 50000, i: "eth0", o: "eth1", st: "ESTABLISHED" }]] }],
    sol: `iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i eth1 -o eth0 -s 192.168.10.0/24 -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A FORWARD -i eth0 -d 192.168.20.10 -p tcp -m multiport --dports 80,443 -j ACCEPT` },
  { id: "fix", ip: "192.168.1.100", t: ["Найди ошибки", "Find the mistakes"],
    q: ["Коллега написал правила, но они не работают. Требования: по умолчанию всё входящее запрещено, веб (80, 443) открыт всем, SSH только из 192.168.10.0/24. Исправьте набор.", "A colleague wrote these rules, but they do not work. Requirements: incoming traffic is denied by default, web (80, 443) is open to everyone, SSH only from 192.168.10.0/24. Fix the set."],
    start: `iptables -P INPUT ACCEPT
iptables -A INPUT -p tcp --dport 22 -j DROP
iptables -A INPUT -p tcp -s 192.168.10.0/24 --dport 22 -j ACCEPT
iptables -A INPUT -p udp --dport 80 -j ACCEPT
iptables -A INPUT --dport 443 -j ACCEPT`,
    note: ["Пять ошибок: политика ACCEPT; DROP для SSH раньше разрешения; UDP вместо TCP для порта 80; нет -p tcp у порта 443; нет ESTABLISHED,RELATED.", "Five mistakes: the ACCEPT policy; SSH DROP before the allow rule; UDP instead of TCP for port 80; no -p tcp for port 443; no ESTABLISHED,RELATED rule."],
    req: [DENY, EST, { t: ["HTTP и HTTPS открыты всем", "HTTP and HTTPS are open to everyone"], k: [[1, { dp: 80 }], [1, { dp: 443 }]] }, { t: ["SSH разрешён из 192.168.10.0/24", "SSH is allowed from 192.168.10.0/24"], k: [[1, { dp: 22, s: "192.168.10.7" }]] }, { t: ["SSH из других сетей закрыт", "SSH from other networks is closed"], k: [[0, { dp: 22 }]] }, LO],
    sol: DROP + BASE + `iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A INPUT -p tcp -s 192.168.10.0/24 --dport 22 -j ACCEPT` }
];
SCEN.push({ id: "malware", ip: "203.0.113.66", t: ["Блокировка вредоносного сервера", "Blocking a malware server"],
  q: ["Linux-маршрутизатор пропускает трафик локальной сети 192.168.10.0/24 (eth1) в интернет (eth0), политика FORWARD = ACCEPT. IDS сообщила, что внутренний компьютер скачал файл с сервера 203.0.113.66 через TCP-порт 6666.\n1. Запретите узлам локальной сети обращаться к этому серверу по порту 6666.\n2. Остальной трафик должен работать как раньше.", "A Linux router forwards traffic from the LAN 192.168.10.0/24 (eth1) to the internet (eth0); the FORWARD policy is ACCEPT. The IDS reports that an internal computer downloaded a file from server 203.0.113.66 on TCP port 6666.\n1. Stop LAN hosts from contacting this server on port 6666.\n2. All other traffic must keep working."],
  note: ["Пакеты идут через маршрутизатор, поэтому цепочка FORWARD. Ключ -I ставит правило первым, чтобы его не опередило разрешающее. На эту же связку, оповещение IDS и правило межсетевого экрана, в курсе есть лабораторная 21.1.7.", "The packets pass through the router, so the chain is FORWARD. The -I option puts the rule first, so no allow rule comes before it. Lab 21.1.7 in the course covers the same pair: an IDS alert and a firewall rule."],
  req: [{ t: ["Доступ к 203.0.113.66:6666 закрыт", "Access to 203.0.113.66:6666 is closed"], k: [[0, { chain: "FORWARD", s: "192.168.10.5", d: "203.0.113.66", dp: 6666, i: "eth1", o: "eth0" }], [0, { chain: "FORWARD", s: "192.168.10.77", d: "203.0.113.66", dp: 6666, i: "eth1", o: "eth0" }]] }, { t: ["Остальной трафик проходит", "Other traffic passes"], k: [[2, { chain: "FORWARD", s: "192.168.10.5", dp: 443, d: "8.8.8.8", i: "eth1", o: "eth0" }], [2, { chain: "FORWARD", s: "192.168.10.5", d: "8.8.8.8", dp: 6666, i: "eth1", o: "eth0" }]] }],
  sol: "iptables -I FORWARD -p tcp -s 192.168.10.0/24 -d 203.0.113.66 --dport 6666 -j DROP" });
// Short exam format: a table of devices, then a) and b), one rule each. Every part is worth 10: 5 for a working rule, 5 for a precise one.
const via = (s, d, x) => ({ chain: "FORWARD", s, d, ...x }), to = (s, d, x) => ({ s, d, ...x }), from = (s, d, x) => ({ chain: "OUTPUT", s, d, ...x });
const PING = { p: "icmp", icmp: "echo-request" }, PONG = { p: "icmp", icmp: "echo-reply" }, UNR = { p: "icmp", icmp: "destination-unreachable" };
const part = (l, t, k, other) => [{ t: t.map(x => `${l}) ${x}`), k }, { t: [`${l}) Правило точное: лишние пакеты под него не попадают`, `${l}) The rule is precise: it does not match other packets`], k: [...k, ...other] }];
SCEN.push(
  { id: "ab1", t: ["1. ICMP", "1. ICMP"], net: [["H5", "192.168.1.5"], ["H10", "192.168.2.10"], ["R1", "192.168.1.1"]],
    q: ["Сеть состоит из двух узлов, соединённых через Linux-маршрутизатор R1.", "A network consists of two hosts connected through a Linux router R1."],
    ab: ["a) Напишите на R1 правило iptables, которое разрешает узлу H5 отправлять пакеты ICMP узлу H10.\nb) Напишите на R1 правило iptables, которое молча отбрасывает все пакеты ICMP от узла H5 к самому маршрутизатору R1.", "a) Write an iptables rule on router R1 to allow host H5 to send ICMP packets to host H10.\nb) Write an iptables rule on router R1 to silently drop all ICMP packets sent from host H5 to router R1 itself."],
    note: ["a) H10 находится за маршрутизатором, пакет идёт через R1: FORWARD. b) Получатель сам R1: INPUT. «Silently drop» означает DROP: REJECT отправил бы отправителю сообщение об ошибке. Сказано «ICMP packets», а не «ping», поэтому --icmp-type не нужен.", "a) H10 is behind the router, so the packet passes through R1: FORWARD. b) The receiver is R1 itself: INPUT. \"Silently drop\" means DROP: REJECT would send an error message to the sender. The task says \"ICMP packets\", not \"ping\", so --icmp-type is not needed."],
    req: [...part("a", ["Любой ICMP от H5 к H10 разрешён правилом", "Any ICMP from H5 to H10 is allowed by a rule"], [[1, via("192.168.1.5", "192.168.2.10", PING)], [1, via("192.168.1.5", "192.168.2.10", UNR)]], [[3, via("192.168.1.6", "192.168.2.10", PING)], [3, via("192.168.1.5", "192.168.2.11", PING)], [3, via("192.168.1.5", "192.168.2.10", { dp: 80 })]]),
      ...part("b", ["Любой ICMP от H5 к R1 отброшен через DROP", "Any ICMP from H5 to R1 is dropped with DROP"], [["DROP", to("192.168.1.5", "192.168.1.1", PING)], ["DROP", to("192.168.1.5", "192.168.1.1", UNR)]], [[4, to("192.168.1.6", "192.168.1.1", PING)], [4, to("192.168.1.5", "192.168.1.1", { dp: 22 })]])],
    sol: `# a) through R1: FORWARD
iptables -A FORWARD -p icmp -s 192.168.1.5 -d 192.168.2.10 -j ACCEPT
# b) to R1 itself: INPUT
iptables -A INPUT -p icmp -s 192.168.1.5 -d 192.168.1.1 -j DROP` },
  { id: "ab2", t: ["2. SSH и Telnet", "2. SSH and Telnet"], net: [["Admin", "10.0.1.10"], ["Server", "10.0.2.20"], ["R1", "10.0.1.1"]],
    q: ["Компьютер администратора (сеть 10.0.1.0/24) и сервер соединены через Linux-маршрутизатор R1.", "The administrator's computer (network 10.0.1.0/24) and a server are connected through a Linux router R1."],
    ab: ["a) Напишите на R1 правило, которое разрешает узлу Admin подключаться к узлу Server по SSH.\nb) Напишите на R1 правило, которое молча отбрасывает подключения Telnet из сети 10.0.1.0/24 к самому R1.", "a) Write an iptables rule on router R1 to allow host Admin to connect to host Server using SSH.\nb) Write an iptables rule on router R1 to silently drop Telnet connections from network 10.0.1.0/24 to router R1 itself."],
    note: ["Номера портов в задании не даны, их надо помнить: SSH 22, Telnet 23, оба TCP. Перед --dport обязательно -p tcp. В пункте b источник не один узел, а вся сеть с маской /24.", "The task does not give the port numbers, so remember them: SSH 22, Telnet 23, both TCP. --dport always needs -p tcp. In part b the source is a whole /24 network, not one host."],
    req: [...part("a", ["SSH от Admin к Server разрешён правилом", "SSH from Admin to Server is allowed by a rule"], [[1, via("10.0.1.10", "10.0.2.20", { dp: 22 })]], [[3, via("10.0.1.11", "10.0.2.20", { dp: 22 })], [3, via("10.0.1.10", "10.0.2.21", { dp: 22 })], [3, via("10.0.1.10", "10.0.2.20", { dp: 23 })]]),
      ...part("b", ["Telnet из 10.0.1.0/24 к R1 отброшен через DROP", "Telnet from 10.0.1.0/24 to R1 is dropped with DROP"], [["DROP", to("10.0.1.10", "10.0.1.1", { dp: 23 })], ["DROP", to("10.0.1.200", "10.0.1.1", { dp: 23 })]], [[4, to("10.0.1.10", "10.0.1.1", { dp: 22 })], [4, to("10.0.2.20", "10.0.1.1", { dp: 23 })]])],
    sol: `# a) through R1: FORWARD, SSH = TCP 22
iptables -A FORWARD -p tcp -s 10.0.1.10 -d 10.0.2.20 --dport 22 -j ACCEPT
# b) to R1 itself: INPUT, Telnet = TCP 23
iptables -A INPUT -p tcp -s 10.0.1.0/24 -d 10.0.1.1 --dport 23 -j DROP` },
  { id: "ab3", t: ["3. DNS и OUTPUT", "3. DNS and OUTPUT"], net: [["LAN", "192.168.10.0/24"], ["DNS server", "192.168.20.53"], ["R1", "192.168.10.1"]],
    q: ["Локальная сеть обращается к DNS-серверу через Linux-маршрутизатор R1.", "A local network reaches a DNS server through a Linux router R1."],
    ab: ["a) Напишите на R1 правило, которое разрешает сети LAN отправлять DNS-запросы (UDP) узлу DNS server.\nb) Напишите на R1 правило, которое молча отбрасывает DNS-запросы (UDP), отправленные самим R1 на 8.8.8.8.", "a) Write an iptables rule on router R1 to allow the LAN to send DNS queries (UDP) to the DNS server.\nb) Write an iptables rule on router R1 to silently drop DNS queries (UDP) sent by router R1 itself to 8.8.8.8."],
    note: ["Пункт b проверяет третью цепочку: пакет создал сам R1, значит OUTPUT. DNS использует порт 53.", "Part b tests the third chain: R1 itself created the packet, so use OUTPUT. DNS uses port 53."],
    req: [...part("a", ["DNS по UDP из LAN к серверу разрешён правилом", "DNS over UDP from the LAN to the server is allowed by a rule"], [[1, via("192.168.10.7", "192.168.20.53", { p: "udp", dp: 53 })], [1, via("192.168.10.200", "192.168.20.53", { p: "udp", dp: 53 })]], [[3, via("192.168.11.7", "192.168.20.53", { p: "udp", dp: 53 })], [3, via("192.168.10.7", "192.168.20.54", { p: "udp", dp: 53 })], [3, via("192.168.10.7", "192.168.20.53", { p: "udp", dp: 161 })]]),
      ...part("b", ["DNS от R1 к 8.8.8.8 отброшен через DROP", "DNS from R1 to 8.8.8.8 is dropped with DROP"], [["DROP", from("192.168.10.1", "8.8.8.8", { p: "udp", dp: 53 })]], [[4, from("192.168.10.1", "192.168.20.53", { p: "udp", dp: 53 })], [4, from("192.168.10.1", "8.8.8.8", { p: "udp", dp: 123 })]])],
    sol: `# a) through R1: FORWARD, DNS = UDP 53
iptables -A FORWARD -p udp -s 192.168.10.0/24 -d 192.168.20.53 --dport 53 -j ACCEPT
# b) created by R1 itself: OUTPUT
iptables -A OUTPUT -p udp -d 8.8.8.8 --dport 53 -j DROP` },
  { id: "ab4", t: ["4. REJECT или DROP", "4. REJECT or DROP"], net: [["H5", "192.168.1.5"], ["H10", "192.168.2.10"], ["R1", "192.168.1.1"]],
    q: ["Два узла соединены через Linux-маршрутизатор R1. Внешняя сеть 203.0.113.0/24 атакует R1.", "Two hosts are connected through a Linux router R1. The external network 203.0.113.0/24 is attacking R1."],
    ab: ["a) Напишите на R1 правило, которое запрещает узлу H5 обращаться к узлу H10 по HTTP и сообщает отправителю об отказе.\nb) Напишите на R1 правило, которое молча отбрасывает весь трафик из сети 203.0.113.0/24 к самому R1.", "a) Write an iptables rule on router R1 to block HTTP traffic from host H5 to host H10 and notify the sender that it was refused.\nb) Write an iptables rule on router R1 to silently drop all traffic from network 203.0.113.0/24 to router R1 itself."],
    note: ["Слово в задании выбирает действие: «silently» = DROP, «notify the sender», «send an error» = REJECT. «All traffic» значит без -p и без порта.", "The wording picks the target: \"silently\" = DROP, \"notify the sender\" or \"send an error\" = REJECT. \"All traffic\" means no -p and no port."],
    req: [...part("a", ["HTTP от H5 к H10 отклонён через REJECT", "HTTP from H5 to H10 is refused with REJECT"], [["REJECT", via("192.168.1.5", "192.168.2.10", { dp: 80 })]], [[4, via("192.168.1.6", "192.168.2.10", { dp: 80 })], [4, via("192.168.1.5", "192.168.2.11", { dp: 80 })], [4, via("192.168.1.5", "192.168.2.10", { dp: 443 })]]),
      ...part("b", ["Весь трафик из 203.0.113.0/24 к R1 отброшен через DROP", "All traffic from 203.0.113.0/24 to R1 is dropped with DROP"], [["DROP", to("203.0.113.9", "192.168.1.1", { dp: 22 })], ["DROP", to("203.0.113.200", "192.168.1.1", PING)], ["DROP", to("203.0.113.9", "192.168.1.1", { p: "udp", dp: 53 })]], [[4, to("203.0.114.9", "192.168.1.1", { dp: 22 })], [4, to("192.168.1.5", "192.168.1.1", { dp: 22 })]])],
    sol: `# a) through R1: FORWARD, notify the sender = REJECT
iptables -A FORWARD -p tcp -s 192.168.1.5 -d 192.168.2.10 --dport 80 -j REJECT
# b) to R1 itself: INPUT, silently = DROP
iptables -A INPUT -s 203.0.113.0/24 -d 192.168.1.1 -j DROP` },
  { id: "ab5", t: ["5. Только ping", "5. Ping only"], net: [["H5", "192.168.1.5"], ["H10", "192.168.2.10"], ["R1", "192.168.1.1"]],
    q: ["Два узла соединены через Linux-маршрутизатор R1. H5 должен пинговать H10, но не наоборот.", "Two hosts are connected through a Linux router R1. H5 must be able to ping H10, but not the other way round."],
    ab: ["a) Напишите на R1 правило, которое разрешает узлу H5 отправлять узлу H10 только эхо-запросы ICMP.\nb) Напишите на R1 правило, которое разрешает узлу H10 отправлять узлу H5 только эхо-ответы ICMP.", "a) Write an iptables rule on router R1 to allow host H5 to send only ICMP echo requests to host H10.\nb) Write an iptables rule on router R1 to allow host H10 to send only ICMP echo replies to host H5."],
    note: ["Ping состоит из двух пакетов: echo-request (тип 8) туда и echo-reply (тип 0) обратно. В пункте b источник и получатель меняются местами.", "A ping is two packets: echo-request (type 8) there and echo-reply (type 0) back. In part b the source and the destination swap places."],
    req: [...part("a", ["Эхо-запрос от H5 к H10 разрешён правилом", "Echo request from H5 to H10 is allowed by a rule"], [[1, via("192.168.1.5", "192.168.2.10", PING)]], [[3, via("192.168.1.5", "192.168.2.10", UNR)], [3, via("192.168.1.6", "192.168.2.10", PING)], [3, via("192.168.1.5", "192.168.2.11", PING)]]),
      ...part("b", ["Эхо-ответ от H10 к H5 разрешён правилом", "Echo reply from H10 to H5 is allowed by a rule"], [[1, via("192.168.2.10", "192.168.1.5", { ...PONG, st: "ESTABLISHED" })]], [[3, via("192.168.2.10", "192.168.1.5", PING)], [3, via("192.168.2.11", "192.168.1.5", { ...PONG, st: "ESTABLISHED" })]])],
    sol: `# a) echo-request = type 8
iptables -A FORWARD -p icmp --icmp-type echo-request -s 192.168.1.5 -d 192.168.2.10 -j ACCEPT
# b) echo-reply = type 0, the other direction
iptables -A FORWARD -p icmp --icmp-type echo-reply -s 192.168.2.10 -d 192.168.1.5 -j ACCEPT` },
  { id: "ab6", t: ["6. Несколько портов", "6. Several ports"], net: [["LAN", "192.168.1.0/24"], ["H7", "192.168.1.7"], ["Web server", "192.168.2.80"], ["R1", "192.168.1.1"]],
    q: ["Локальная сеть обращается к веб-серверу через Linux-маршрутизатор R1. Узел H7 заражён.", "A local network reaches a web server through a Linux router R1. Host H7 is infected."],
    ab: ["a) Напишите на R1 правило, которое разрешает сети LAN обращаться к узлу Web server по HTTP и HTTPS.\nb) Напишите на R1 правило, которое молча отбрасывает пакеты UDP от узла H7 к узлу Web server на порты с 6000 по 6010.", "a) Write an iptables rule on router R1 to allow the LAN to access the web server using HTTP and HTTPS.\nb) Write an iptables rule on router R1 to silently drop UDP packets from host H7 to the web server on ports 6000 to 6010."],
    note: ["Список портов: -m multiport --dports 80,443. Диапазон: --dport 6000:6010, через двоеточие и без multiport. Два отдельных правила в пункте a тоже верны.", "A list of ports: -m multiport --dports 80,443. A range: --dport 6000:6010, with a colon and without multiport. Two separate rules in part a are also correct."],
    req: [...part("a", ["HTTP и HTTPS из LAN к серверу разрешены правилом", "HTTP and HTTPS from the LAN to the server are allowed by a rule"], [[1, via("192.168.1.20", "192.168.2.80", { dp: 80 })], [1, via("192.168.1.200", "192.168.2.80", { dp: 443 })]], [[3, via("192.168.1.20", "192.168.2.80", { dp: 22 })], [3, via("192.168.3.20", "192.168.2.80", { dp: 80 })], [3, via("192.168.1.20", "192.168.2.81", { dp: 443 })]]),
      ...part("b", ["UDP 6000–6010 от H7 отброшен через DROP", "UDP 6000–6010 from H7 is dropped with DROP"], [["DROP", via("192.168.1.7", "192.168.2.80", { p: "udp", dp: 6000 })], ["DROP", via("192.168.1.7", "192.168.2.80", { p: "udp", dp: 6010 })]], [[4, via("192.168.1.7", "192.168.2.80", { p: "udp", dp: 6011 })], [4, via("192.168.1.8", "192.168.2.80", { p: "udp", dp: 6005 })], [4, via("192.168.1.7", "192.168.2.81", { p: "udp", dp: 6005 })]])],
    sol: `# a) a list of ports: multiport
iptables -A FORWARD -p tcp -s 192.168.1.0/24 -d 192.168.2.80 -m multiport --dports 80,443 -j ACCEPT
# b) a range of ports: from:to
iptables -A FORWARD -p udp -s 192.168.1.7 -d 192.168.2.80 --dport 6000:6010 -j DROP` },
  { id: "ab7", t: ["7. Состояния соединений", "7. Connection states"], net: [["LAN", "192.168.1.0/24"], ["DMZ", "192.168.2.0/24"], ["R1", "192.168.1.1"]],
    q: ["Локальная сеть и DMZ соединены через Linux-маршрутизатор R1. Соединения открывает только LAN.", "A LAN and a DMZ are connected through a Linux router R1. Only the LAN opens connections."],
    ab: ["a) Напишите на R1 правило, которое разрешает пакеты из DMZ в LAN, если они относятся к уже установленным соединениям.\nb) Напишите на R1 правило, которое молча отбрасывает новые соединения из DMZ в LAN.", "a) Write an iptables rule on router R1 to allow packets from the DMZ to the LAN that belong to established connections.\nb) Write an iptables rule on router R1 to silently drop new connections from the DMZ to the LAN."],
    note: ["Состояние указывают через -m conntrack --ctstate (или старый вариант -m state --state). NEW: первый пакет соединения, ESTABLISHED: ответы, RELATED: связанные, например ошибка ICMP.", "The state is set with -m conntrack --ctstate (or the older -m state --state). NEW is the first packet of a connection, ESTABLISHED means replies, RELATED means linked traffic, such as an ICMP error."],
    req: [...part("a", ["Пакеты установленных соединений разрешены правилом", "Packets of established connections are allowed by a rule"], [[1, via("192.168.2.9", "192.168.1.9", { sp: 443, dp: 50000, st: "ESTABLISHED" })]], [[3, via("192.168.2.9", "192.168.1.9", { dp: 22 })]]),
      ...part("b", ["Новые соединения из DMZ в LAN отброшены через DROP", "New connections from the DMZ to the LAN are dropped with DROP"], [["DROP", via("192.168.2.9", "192.168.1.9", { dp: 22 })], ["DROP", via("192.168.2.200", "192.168.1.9", { p: "udp", dp: 53 })]], [[4, via("192.168.1.9", "192.168.2.9", { dp: 80 })], [4, via("192.168.2.9", "192.168.1.9", { sp: 443, dp: 50000, st: "ESTABLISHED" })]])],
    sol: `# a) replies only
iptables -A FORWARD -s 192.168.2.0/24 -d 192.168.1.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# b) first packets of new connections
iptables -A FORWARD -s 192.168.2.0/24 -d 192.168.1.0/24 -m conntrack --ctstate NEW -j DROP` },
  { id: "ab8", t: ["8. Интерфейсы и «кроме»", "8. Interfaces and \"except\""], net: [["Admin", "192.168.1.10"], ["R1, eth1 (LAN)", "192.168.1.1"], ["R1, eth0 (Internet)", "198.51.100.1"]],
    q: ["Linux-маршрутизатор R1 соединяет локальную сеть (eth1) с интернетом (eth0).", "A Linux router R1 connects a local network (eth1) to the internet (eth0)."],
    ab: ["a) Напишите на R1 правило, которое разрешает весь трафик, пришедший через eth1 и уходящий через eth0.\nb) Напишите на R1 правило, которое молча отбрасывает подключения SSH к самому R1 от всех узлов, кроме Admin.", "a) Write an iptables rule on router R1 to allow all traffic that arrives on eth1 and leaves through eth0.\nb) Write an iptables rule on router R1 to silently drop SSH connections to router R1 itself from every host except Admin."],
    note: ["-i: интерфейс входа, -o: интерфейс выхода, вместе они работают только в FORWARD. «Кроме» записывают восклицательным знаком перед параметром: ! -s 192.168.1.10. Другой верный вариант для b: сначала ACCEPT для Admin, затем DROP для всех.", "-i is the incoming interface and -o the outgoing one; they work together only in FORWARD. \"Except\" is an exclamation mark before the option: ! -s 192.168.1.10. Another correct answer to b: first ACCEPT for Admin, then DROP for everyone."],
    req: [...part("a", ["Трафик eth1 → eth0 разрешён правилом", "Traffic eth1 → eth0 is allowed by a rule"], [[1, via("192.168.1.9", "8.8.8.8", { dp: 443, i: "eth1", o: "eth0" })], [1, via("192.168.1.9", "8.8.8.8", { ...PING, i: "eth1", o: "eth0" })]], [[3, via("8.8.8.8", "192.168.1.9", { dp: 443, i: "eth0", o: "eth1" })]]),
      ...part("b", ["SSH к R1 от остальных узлов отброшен через DROP", "SSH to R1 from other hosts is dropped with DROP"], [["DROP", to("8.8.8.8", "198.51.100.1", { dp: 22 })], ["DROP", to("192.168.1.11", "192.168.1.1", { dp: 22, i: "eth1" })]], [[4, to("192.168.1.10", "192.168.1.1", { dp: 22, i: "eth1" })], [4, to("192.168.1.11", "192.168.1.1", { dp: 443, i: "eth1" })]])],
    sol: `# a) in through eth1, out through eth0: FORWARD
iptables -A FORWARD -i eth1 -o eth0 -j ACCEPT
# b) to R1 itself: INPUT, ! means "except"
iptables -A INPUT -p tcp ! -s 192.168.1.10 --dport 22 -j DROP` }
);
if (typeof module !== "undefined") module.exports = { IPT, SCEN };
