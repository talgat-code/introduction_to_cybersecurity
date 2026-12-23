// node test.js : checks the iptables model and the shape of the content.
const assert = require("assert"), fs = require("fs"), vm = require("vm"), p = require("path");
const { IPT, SCEN } = require("./ipt.js"), { MATCH } = require("./match.js");
const ctx = {}; vm.runInNewContext(["content1.js", "content2.js"].map(f => fs.readFileSync(p.join(__dirname, f), "utf8")).join("\n") + ";this.T=TOPICS", ctx);
const T = ctx.T, pair = x => typeof x === "string" || (x.length === 2 && x.every(s => typeof s === "string" && s));
for (const s of SCEN) {
  const r = IPT.check(s, s.sol); assert.equal(r.score, 20, s.id + JSON.stringify(r)); assert(r.res.every(x => x.ok), s.id);
  assert(IPT.check(s, "").score === 0, s.id + " empty");
  if (s.start) assert(IPT.check(s, s.start).score < 10);
}
const v0 = SCEN[0], e = t => IPT.parse(t).errors.length;
assert.equal(e("iptables -A INPUT --dport 80 -j ACCEPT"), 1);
assert.equal(e("iptables -A input -p tcp --dport 80 -j ACCEPT"), 1);
assert.equal(e("iptables -A INPUT -p tcp --dport 80,443 -j ACCEPT"), 1);
assert.equal(e("iptables -A INPUT -p tcp --dport 80"), 1);
assert.equal(e("sudo iptables -A INPUT -p tcp ! -s 10.0.0.0/255.0.0.0 --dport http -m state --state NEW,ESTABLISHED -j DROP # x"), 0);
assert(IPT.check(v0, v0.sol.replace(/.*443.*\n/, "")).score === 16);
const mail = SCEN.find(s => s.id === "block"), l = mail.sol.split("\n"), b = l.splice(3, 1);
assert(IPT.check(mail, [...l, ...b].join("\n")).score < 20, "order matters");
assert.deepEqual([...T.map(t => t.id)].sort((a, b) => a - b), [...Array(17).keys()]);
for (const t of T) {
  for (const k of ["t", "a", "b", "idea", "trap"]) assert(pair(t[k]), t.id + k);
  for (const [part, lab, txt] of t.p) { assert("ab".includes(part)); assert(pair(lab) && pair(txt)); for (const s of txt) { assert((s.match(/\*/g) || []).length % 2 === 0 && /\*/.test(s), t.id + s); } }
  for (const q of t.quiz) { assert(q.length === 3 && q[1].length === 4 && pair(q[0]) && pair(q[2]) && q[1].every(pair), t.id + q[0]); assert(new Set(q[1].map(o => String(o))).size === 4); }
  for (const w of t.terms) assert(w.length === 3 && pair(w[2]));
}
for (const m of MATCH) { assert.equal(m.r.length, 10, m.id); for (const [c, ru, en] of m.r) assert(m.c[c] && ru && en); assert(new Set(m.r.map(r => r[0])).size === m.c.length); }
assert(IPT.check(SCEN.find(s => s.id === "malware"), "iptables -P FORWARD DROP").score < 20);
const ab = (id, t) => IPT.check(SCEN.find(s => s.id === id), t).score, A1 = "iptables -A FORWARD -p icmp -s 192.168.1.5 -d 192.168.2.10 -j ACCEPT\n", B1 = "iptables -A INPUT -p icmp -s 192.168.1.5 -j ";
assert.equal(ab("ab1", A1 + B1 + "DROP"), 20); assert.equal(ab("ab1", A1), 10); assert.equal(ab("ab1", A1 + B1 + "REJECT"), 10, "silently means DROP");
assert.equal(ab("ab1", A1.replace("FORWARD", "INPUT")), 0, "wrong chain"); assert.equal(ab("ab1", A1.replace("-d 192.168.2.10 ", "")), 5, "too broad"); assert.equal(ab("ab1", "iptables -P INPUT DROP"), 0);
assert.equal(ab("ab8", "iptables -A FORWARD -i eth1 -o eth0 -j ACCEPT\niptables -A INPUT -p tcp -s 192.168.1.10 --dport 22 -j ACCEPT\niptables -A INPUT -p tcp --dport 22 -j DROP"), 20);
for (const s of SCEN.filter(s => s.ab)) assert(pair(s.ab) && pair(s.q) && pair(s.note) && s.net.every(pair) && s.req.length === 4, s.id);
console.log("ok", T.length, "topics", T.reduce((n, t) => n + t.quiz.length, 0), "questions", T.reduce((n, t) => n + t.terms.length, 0), "terms", MATCH.length, "tables", SCEN.length, "scenarios");
console.log("EN words per answer:", T.map(t => t.id + ":" + t.p.reduce((n, x) => n + x[2][1].split(/\s+/).length, 0)).join(" "));
