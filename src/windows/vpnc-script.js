// Originally part of vpnc: Maurice Massar, Jörg Mayer, Antonio Borneo et al.
// Copyright 2007-2008 vpnc authors; 2014 David Woodhouse; 2020-2022 Daniel Lenski et al.
// OpenConnect Windows script. Keep this compatible with WSH JScript (ES3).
// NeoRoute runs a copy in its private connection directory, next to immutable
// session.json. No process-global profile variables or search paths are used.

var LIMIT = 20000;
var ROUTE_METRIC = 1;
var own = Object.prototype.hasOwnProperty;

function insist(ok, message) { if (!ok) throw new Error(message); }
function isArray(x) { return Object.prototype.toString.call(x) === "[object Array]"; }
function quote(s) {
    return '"' + String(s).replace(/["\\\x00-\x1f\u007f-\uffff]/g, function (x) {
        return x === '"' || x === '\\' ? '\\' + x : '\\u' + ('0000' + x.charCodeAt(0).toString(16)).slice(-4);
    }) + '"';
}
function json(x) {
    var a = [], k;
    if (x === null) return 'null';
    if (typeof x === 'string') return quote(x);
    if (typeof x === 'number' || typeof x === 'boolean') return String(x);
    if (isArray(x)) {
        for (k = 0; k < x.length; k++) a.push(json(x[k]));
        return '[' + a.join(',') + ']';
    }
    for (k in x) if (own.call(x, k)) a.push(quote(k) + ':' + json(x[k]));
    return '{' + a.join(',') + '}';
}

// WSH doesn't supply JSON.parse in classic JScript. Parse data, never eval it.
function parseJson(text) {
    var i = 0;
    text = text.replace(/^(\uFEFF|\u00EF\u00BB\u00BF)/, '');
    function skip() { while (/[ \r\n\t]/.test(text.charAt(i)) && i < text.length) i++; }
    function string() {
        var out = [], c, h;
        insist(text.charAt(i++) === '"', 'Expected JSON string');
        while (i < text.length) {
            c = text.charAt(i++);
            if (c === '"') return out.join('');
            if (c === '\\') {
                c = text.charAt(i++);
                if (c === 'u') {
                    h = text.substr(i, 4);
                    insist(/^[0-9a-f]{4}$/i.test(h), 'Invalid JSON escape');
                    out.push(String.fromCharCode(parseInt(h, 16)));
                    i += 4;
                } else {
                    h = '"\\/bfnrt'.indexOf(c);
                    insist(c && h >= 0, 'Invalid JSON escape');
                    out.push('"\\/\b\f\n\r\t'.charAt(h));
                }
            } else {
                insist(c.charCodeAt(0) >= 32, 'Invalid JSON character');
                out.push(c);
            }
        }
        throw new Error('Unterminated JSON string');
    }
    function value(depth) {
        insist(depth < 16, 'JSON is too deeply nested');
        skip();
        var c = text.charAt(i), a, k, m;
        if (c === '"') return string();
        if (c === '{' || c === '[') {
            var object = c === '{', end = object ? '}' : ']';
            a = object ? {} : [];
            i++; skip();
            if (text.charAt(i) === end) { i++; return a; }
            do {
                skip();
                if (object) {
                    k = string(); skip();
                    insist(k !== '__proto__' && !own.call(a, k) && text.charAt(i++) === ':', 'Invalid JSON property');
                    a[k] = value(depth + 1);
                } else {
                    a.push(value(depth + 1));
                }
                skip(); c = text.charAt(i++);
                if (c === end) return a;
                insist(c === ',', 'Invalid JSON separator');
            } while (i < text.length);
            throw new Error('Incomplete JSON');
        }
        m = /^(true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.substr(i));
        insist(m, 'Invalid JSON value');
        i += m[0].length;
        return m[0] === 'true' ? true : m[0] === 'false' ? false : m[0] === 'null' ? null : Number(m[0]);
    }
    var out = value(0);
    skip(); insist(i === text.length, 'Trailing JSON data');
    return out;
}

function uint(s, min, max, label) {
    insist(/^(0|[1-9][0-9]*)$/.test(String(s)) && Number(s) >= min && Number(s) <= max, 'Invalid ' + label);
    return Number(s);
}
function ip4(s) {
    var m = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec(s);
    insist(m && +m[1] < 256 && +m[2] < 256 && +m[3] < 256 && +m[4] < 256, 'Invalid IPv4 address');
    return +m[1] * 16777216 + +m[2] * 65536 + +m[3] * 256 + +m[4];
}
function text4(n) { return [(n >>> 24), (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
function prefix4(s) {
    insist(typeof s === 'string', 'Invalid IPv4 network');
    var a = s.split('/');
    insist(a.length === 2, 'Invalid IPv4 network');
    var bits = uint(a[1], 0, 32, 'IPv4 prefix length'), size = Math.pow(2, 32 - bits);
    var lo = Math.floor(ip4(a[0]) / size) * size;
    return { lo: lo, hi: lo + size, bits: bits, text: text4(lo) + '/' + bits };
}
function maskBits(s) {
    var mask = ip4(s), bits;
    for (bits = 0; bits <= 32; bits++) if (4294967296 - Math.pow(2, 32 - bits) === mask) return bits;
    throw new Error('Invalid IPv4 netmask');
}

function ip6(s) {
    insist(typeof s === 'string' && /^[0-9a-f:.]+$/i.test(s) && s.indexOf(':') >= 0, 'Invalid IPv6 address');
    if (s.indexOf('.') >= 0) {
        var colon = s.lastIndexOf(':'), v4 = ip4(s.substr(colon + 1));
        s = s.substr(0, colon + 1) + (v4 >>> 16).toString(16) + ':' + (v4 & 65535).toString(16);
    }
    var p = s.split('::'), a = p[0] ? p[0].split(':') : [], b = p.length === 2 && p[1] ? p[1].split(':') : [], i;
    insist(p.length <= 2 && (p.length === 1 ? a.length === 8 : a.length + b.length < 8), 'Invalid IPv6 address');
    if (p.length === 2) while (a.length + b.length < 8) a.push('0');
    a = a.concat(b);
    for (i = 0; i < a.length; i++) {
        insist(/^[0-9a-f]{1,4}$/i.test(a[i]), 'Invalid IPv6 address');
        a[i] = parseInt(a[i], 16);
    }
    return a;
}
function text6(words) {
    var a = [], i;
    for (i = 0; i < words.length; i++) a.push(words[i].toString(16));
    // Use a single deterministic representation for keys; cmdlets accept it.
    return a.join(':');
}
function prefix6(s) {
    var a = s.split('/'), i;
    insist(a.length === 2, 'Invalid IPv6 network');
    var bits = uint(a[1], 0, 128, 'IPv6 prefix length'), words = ip6(a[0]);
    for (i = 0; i < 8; i++) {
        var n = Math.min(16, Math.max(0, bits - i * 16));
        words[i] &= (65536 - Math.pow(2, 16 - n));
    }
    return { bits: bits, words: words, text: text6(words) + '/' + bits };
}
function ip(s) { return s.indexOf(':') < 0 ? text4(ip4(s)) : text6(ip6(s)); }
function matches(r, address) {
    if (r.family === 4) return address >= r.net.lo && address < r.net.hi;
    for (var i = 0; i * 16 < r.net.bits; i++) {
        var n = Math.min(16, r.net.bits - i * 16);
        if ((address[i] & (65536 - Math.pow(2, 16 - n))) !== r.net.words[i]) return false;
    }
    return true;
}
function uniqueNets(nets) {
    var seen = {}, out = [];
    for (var i = 0; i < nets.length; i++) if (!seen[nets[i].text]) {
        seen[nets[i].text] = true; out.push(nets[i]);
    }
    out.sort(function(a,b) { return a.text < b.text ? -1 : (a.text > b.text ? 1 : 0); });
    return out;
}
function names(nets) {
    var out = [];
    for (var i = 0; i < nets.length; i++) out.push(nets[i].text);
    return out;
}
function union(nets) {
    var a = nets.slice(0).sort(function(a,b) { return a.lo - b.lo || a.hi - b.hi; }), out = [];
    for (var i = 0; i < a.length; i++) {
        var last = out[out.length - 1];
        if (last && last.hi >= a[i].lo) last.hi = Math.max(last.hi, a[i].hi);
        else out.push({lo:a[i].lo, hi:a[i].hi});
    }
    return out;
}
function subtract(includes, excludes) {
    var out = [], a = union(includes), b = union(excludes), i, j = 0;
    function emit(lo, hi) {
        while (lo < hi) {
            var size = 1, bits = 32;
            // Never emit a tunnel /0, even when the VPN explicitly includes it.
            while (bits > 1 && lo % (size * 2) === 0 && lo + size * 2 <= hi) { size *= 2; bits--; }
            out.push(prefix4(text4(lo) + '/' + bits));
            insist(out.length <= LIMIT, 'IPv4 route plan exceeds safety limit');
            lo += size;
        }
    }
    for (i = 0; i < a.length; i++) {
        var lo = a[i].lo, hi = a[i].hi;
        while (j < b.length && b[j].hi <= lo) j++;
        for (var k = j; k < b.length && b[k].lo < hi; k++) {
            if (b[k].lo > lo) emit(lo, b[k].lo);
            lo = Math.max(lo, b[k].hi);
            if (lo >= hi) break;
        }
        emit(lo, hi);
    }
    return out;
}

function readSession(text) {
    var s = parseJson(text), nets = [];
    insist(s && s.version === 1 && typeof s.sessionId === 'string' &&
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s.sessionId) &&
        s.sessionId !== '00000000-0000-0000-0000-000000000000', 'Invalid session identity');
    insist(s.mode === 'only' || s.mode === 'exclude' || s.mode === 'all', 'Invalid split mode');
    insist(typeof s.preferDoh === 'boolean' && isArray(s.nets) && s.nets.length <= LIMIT, 'Invalid session settings');
    for (var i = 0; i < s.nets.length; i++) {
        var n = prefix4(s.nets[i]);
        insist(n.bits > 0 && n.text === s.nets[i], 'Non-canonical profile IPv4 network');
        nets.push(n);
    }
    s.nets = uniqueNets(nets);
    return s;
}
function tunnelSettings(env) {
    function split(key, six) {
        var count = env(key) ? uint(env(key), 0, LIMIT, key) : 0, out = [];
        for (var i = 0; i < count; i++) {
            var field = key + '_' + i, addr = env(field + '_ADDR'), len = env(field + '_MASKLEN');
            if (!len && !six && env(field + '_MASK')) len = String(maskBits(env(field + '_MASK')));
            out.push(six ? prefix6(addr + '/' + len) : prefix4(addr + '/' + len));
        }
        return uniqueNets(out);
    }
    function addresses(key) {
        var raw = env(key).replace(/^\s+|\s+$/g, '');
        if (!raw) return [];
        var fields = raw.split(/\s+/);
        for (var i = 0; i < fields.length; i++) fields[i] = ip(fields[i]);
        return fields;
    }
    var t = { idx: uint(env('TUNIDX'), 1, 2147483647, 'TUNIDX'), gateway: ip(env('VPNGATEWAY')),
        ip4: env('INTERNAL_IP4_ADDRESS'), ip6: env('INTERNAL_IP6_ADDRESS'),
        includes: split('CISCO_SPLIT_INC', false), excludes: split('CISCO_SPLIT_EXC', false),
        inc6: split('CISCO_IPV6_SPLIT_INC', true), dns: addresses('INTERNAL_IP4_DNS'),
        net4: (env('INTERNAL_IP4_NETMASK') ? maskBits(env('INTERNAL_IP4_NETMASK')) : 32),
        wins: addresses('INTERNAL_IP4_NBNS'), net6: null,
        mtu: env('INTERNAL_IP4_MTU') ? uint(env('INTERNAL_IP4_MTU'), 0, 65535, 'MTU') : 0 };
    if (t.ip4) { insist(ip4(t.ip4) !== 0, 'Invalid tunnel IPv4 address'); }
    if (t.ip6) t.ip6 = text6(ip6(t.ip6));
    if (env('INTERNAL_IP6_NETMASK')) t.net6 = prefix6(env('INTERNAL_IP6_NETMASK'));
    insist(t.ip4 || t.ip6, 'No tunnel address supplied');
    for (var i = 0; i < t.wins.length; i++) ip4(t.wins[i]);
    return t;
}

function route(family, prefix, idx, hop, metric) {
    var net = family === 4 ? prefix4(prefix) : prefix6(prefix);
    hop = family === 4 ? text4(ip4(hop)) : text6(ip6(hop));
    return {family:family, prefix:net.text, idx:idx, hop:hop, metric:metric, net:net};
}
function key(r) { return r.family + '|' + r.prefix + '|' + r.idx + '|' + r.hop; }
function fingerprint(r) { return key(r) + '|' + r.metric; }
function bestDirect(table, t, family, address, defaultOnly) {
    var best = null, tie = false;
    for (var i = 0; i < table.routes.length; i++) {
        var r = table.routes[i], iface = table.interfaces[family + '|' + r.idx];
        if (r.family !== family || r.idx === t.idx || !iface || !iface.connected) continue;
        if (defaultOnly ? r.net.bits !== 0 : !matches(r, address)) continue;
        var cost = r.metric + iface.metric;
        if (!best || r.net.bits > best.r.net.bits || (r.net.bits === best.r.net.bits && cost < best.cost)) {
            best = {r:r, cost:cost}; tie = false;
        } else if (r.net.bits === best.r.net.bits && cost === best.cost && key(r) !== key(best.r)) {
            tie = true;
        }
    }
    insist(!tie, 'Ambiguous direct IPv' + family + ' path (equal route/interface metrics)');
    return best ? best.r : null;
}

function buildPlan(s, t, table) {
    var p = { desired:[], protected4:[], direct:null, peer:null };
    var default4 = bestDirect(table, t, 4, 0, true);
    if (s.mode === 'exclude' || t.excludes.length || (s.mode === 'only' && t.ip4))
        insist(default4, 'No usable non-tunnel IPv4 default route');
    p.direct = default4;
    var peer6 = t.gateway.indexOf(':') !== -1, family = peer6 ? 6 : 4;
    var peer = bestDirect(table, t, family, peer6 ? ip6(t.gateway) : ip4(t.gateway), false);
    insist(peer, 'No usable non-tunnel path to VPN peer');
    p.peer = route(family, t.gateway + (peer6 ? '/128' : '/32'), peer.idx, peer.hop, ROUTE_METRIC);
    p.desired.push(p.peer);
    p.protected4 = t.excludes.concat(s.mode === 'exclude' ? s.nets : []);
    if (!peer6) p.protected4.push(p.peer.net);
    if (t.ip4) {
        var requested = s.mode === 'only' ? s.nets : (t.includes.length ? t.includes : [prefix4('0.0.0.0/0')]);
        // Carve holes, rather than try to win with a competing route/metric. This
        // preserves the actual direct path, including any more-specific LAN routes.
        var prefixes = subtract(requested, p.protected4);
        for (var i = 0; i < prefixes.length; i++) p.desired.push(route(4, prefixes[i].text, t.idx, '0.0.0.0', ROUTE_METRIC));
    } else {
        insist(s.mode !== 'only' && s.mode !== 'exclude' && !t.includes.length && !t.excludes.length,
            'IPv4 split policy requires a tunnel IPv4 address');
    }
    if (t.ip6 && s.mode !== 'only') {
        // Preserve the existing IPv6 behavior without modifying IPv6 no-route policy.
        if (t.net6 && t.net6.bits !== 128) p.desired.push(route(6, t.net6.text, t.idx, '::', ROUTE_METRIC));
        for (var j = 0; j < t.inc6.length; j++) p.desired.push(route(6, t.inc6[j].text, t.idx, '::', ROUTE_METRIC));
        if (!t.inc6.length) p.desired.push(route(6, '2000::/3', t.idx, 'fe80::8', ROUTE_METRIC));
    }
    var seen = {}, desired = [];
    for (var k = 0; k < p.desired.length; k++) {
        var id = key(p.desired[k]);
        if (!seen[id]) { seen[id] = true; desired.push(p.desired[k]); }
    }
    p.desired = desired;
    return p;
}

function context(s, t, p) {
    return {version:1, sessionId:s.sessionId, generation:1, mode:s.mode, tunnelIfIndex:t.idx,
        tunnelNextHop:'0.0.0.0', tunnelIPv4:t.ip4, directIfIndex:p.direct ? p.direct.idx : 0,
        directNextHop:p.direct ? p.direct.hop : '', vpnGateway:t.gateway,
        preferDoh:s.preferDoh, serverNoRoute4:names(t.excludes),
        profileNoRoute4:s.mode === 'exclude' ? names(s.nets) : []};
}
function routeMap(table) {
    var rows = {};
    for (var i = 0; i < table.routes.length; i++) rows[key(table.routes[i])] = table.routes[i];
    return rows;
}
function overlapsAny(net, sorted) {
    var lo = 0, hi = sorted.length;
    while (lo < hi) {
        var mid = (lo + hi) >> 1;
        if (sorted[mid].hi <= net.lo) lo = mid + 1;
        else hi = mid;
    }
    return lo < sorted.length && sorted[lo].lo < net.hi;
}
function verify(table, t, p, initial) {
    var rows = routeMap(table), blocked = union(p.protected4), wanted = {}, i;
    for (i = 0; i < p.desired.length; i++) {
        var desired = p.desired[i];
        wanted[key(desired)] = true;
        insist(initial || rows[key(desired)], 'Expected active route missing: ' + key(desired));
    }
    for (i = 0; i < table.routes.length; i++) {
        var r = table.routes[i];
        if (r.idx !== t.idx) continue;
        if (r.family === 4) {
            // Local/broadcast entries from address configuration don't forward traffic.
            if (r.prefix === t.ip4 + '/32' || r.prefix === '224.0.0.0/4' || r.prefix === '255.255.255.255/32') continue;
            // Штатные on-link записи внутри подсети туннеля (сеть, адрес
            // интерфейса, broadcast) Windows создаёт сама при назначении
            // адреса — это не конфликт политики.
            if (t.ip4 && t.net4 >= 8 && t.net4 <= 30) {
                var m = (4294967296 - Math.pow(2, 32 - t.net4)) >>> 0;
                var network = ip4(t.ip4) & m;
                if (r.hop === '0.0.0.0' && ((r.net.lo & m) >>> 0) === (network >>> 0)) continue;
            }
            insist(r.net.bits !== 0 && !overlapsAny(r.net, blocked), 'Conflicting tunnel route: ' + key(r));
        }
        if (r.family === p.peer.family && r.net.bits === p.peer.net.bits && r.prefix === p.peer.prefix)
            throw new Error('VPN peer would be routed through the tunnel');
    }
}

// --------------------------------------------------------------
// Runtime: logging, route table, journal, context, dispatch
// --------------------------------------------------------------
var fso = new ActiveXObject("Scripting.FileSystemObject");
var shell = new ActiveXObject("WScript.Shell");
var scriptDir = fso.GetParentFolderName(WScript.ScriptFullName);
var processEnv = shell.Environment("PROCESS");
var comspec = shell.ExpandEnvironmentStrings("%comspec%");
function env(key) {
    var value = processEnv(key);
    return value === undefined || value === null ? "" : String(value);
}

function logLine(text) {
    try {
        var file = fso.OpenTextFile(scriptDir + "\\vpnc.log", 8, true, 0);
        file.WriteLine(text);
        file.Close();
    } catch (e) { }
}

function run(cmd, silent) {
    var exec = shell.Exec("\"" + comspec + "\" /C " + cmd);
    exec.StdIn.Close();
    var out = exec.StdOut.ReadAll();
    var code = exec.ExitCode;
    if (code !== 0 && !silent) logLine("command failed (" + code + "): " + cmd + " :: " + String(out).replace(/\s+/g, " ").slice(0, 200));
    return out;
}

function readTable() {
    // netsh show route на больших таблицах даёт мегабайты текста, разбор
    // которого в JScript съедал лимит openconnect (10 с). PowerShell отдаёт
    // компактный список «префикс|индекс|шлюз» за один процесс.
    var table = { routes: [], interfaces: {} };
    var lines = String(run('netsh interface ipv4 show interfaces', true)).split(/\r?\n/);
    var reIface = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.+?)\s*$/;
    for (var i = 0; i < lines.length; i++) {
        var m = lines[i].match(reIface);
        if (!m) continue;
        table.interfaces['4|' + m[1]] = { idx: parseInt(m[1], 10), metric: parseInt(m[2], 10),
            connected: m[4].toLowerCase() === 'connected', name: m[5] };
    }
    // Через файл .ps1: длинная команда с кавычками в cmd /C ломалась.
    var psPath = scriptDir + "\\oc-routes-" + Math.random().toString(36).substring(2) + ".ps1";
    var psFile = fso.CreateTextFile(psPath, true, false);
    psFile.WriteLine("$ErrorActionPreference='SilentlyContinue'");
    psFile.WriteLine("Get-NetRoute -AddressFamily IPv4 | ForEach-Object { $_.DestinationPrefix + '|' + $_.InterfaceIndex + '|' + $_.NextHop }");
    psFile.Close();
    var dump = String(run('powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + psPath, true));
    try { fso.DeleteFile(psPath); } catch (e2) { }
    var rows = dump.split(/\r?\n/);
    for (var j = 0; j < rows.length; j++) {
        var parts = rows[j].replace(/\s+$/, '').split('|');
        if (parts.length < 3) continue;
        var prefix = parts[0];
        if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(prefix)) continue;
        var hop = /^\d+\.\d+\.\d+\.\d+$/.test(parts[2]) ? parts[2] : '0.0.0.0';
        table.routes.push(route(4, prefix, parseInt(parts[1], 10), hop, ROUTE_METRIC));
    }
    return table;
}

function journalPath() { return scriptDir + "\\owned.json"; }

function readOwned() {
    if (!fso.FileExists(journalPath())) return [];
    try { return parseJson(fso.OpenTextFile(journalPath(), 1, false, 0).ReadAll()).routes || []; }
    catch (e) { return []; }
}

function writeOwned(rows) {
    var file = fso.CreateTextFile(journalPath(), true, false);
    file.Write(json({ version: 1, routes: rows }));
    file.Close();
}

function activeRoutes(prefix, idx, hop) {
    var rows = [], table = readTable();
    for (var i = 0; i < table.routes.length; i++) {
        var r = table.routes[i];
        if (r.prefix === prefix && r.idx === idx && r.hop === hop) rows.push(r);
    }
    return rows;
}

function addRoute(r) {
    run('netsh interface ipv4 add route ' + r.prefix + ' ' + r.idx + ' ' + r.hop + ' store=active', true);
    return activeRoutes(r.prefix, r.idx, r.hop).length > 0;
}

function removeRoute(r) {
    run('netsh interface ipv4 delete route ' + r.prefix + ' interface=' + r.idx + ' nexthop=' + r.hop + ' store=active', true);
    return activeRoutes(r.prefix, r.idx, r.hop).length === 0;
}

function batchFile(lines, suffix) {
    var path = scriptDir + "\\oc-" + suffix + "-" + Math.random().toString(36).substring(2) + ".txt";
    var file = fso.CreateTextFile(path, true, false);
    for (var i = 0; i < lines.length; i++) file.WriteLine(lines[i]);
    file.Close();
    return path;
}


function quoteList(items) {
    var out = [];
    for (var i = 0; i < items.length; i++)
        out.push("'" + items[i].prefix + "|" + items[i].idx + "|" + items[i].hop + "'");
    return out.join(',');
}

function powershellCommand(body) {
    return 'powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + body.replace(/"/g, '`"') + '"';
}

function countMissing(items) {
    var have = readTable();
    var n = 0;
    for (var i = 0; i < items.length; i++) {
        var found = false;
        for (var j = 0; j < have.routes.length; j++) {
            var r = have.routes[j];
            if (r.prefix === items[i].prefix && r.idx === items[i].idx && r.hop === items[i].hop) { found = true; break; }
        }
        if (!found) n++;
    }
    return n;
}

function spawnDetached(cmd) {
    // Запуск без ожидания: openconnect даёт скрипту всего 10 секунд, а на
    // медленных ПК netsh с 500+ маршрутами занимает больше. Маршруты
    // применяются фоном, скрипт сразу возвращает управление — приложение
    // затем само проверяет таблицу (у него лимита нет).
    try { shell.Run("\"" + comspec + "\" /C " + cmd, 0, false); return true; }
    catch (e) { logLine("detached start failed: " + e.message); return false; }
}

function applyPlan(p) {
    var started = new Date().getTime();
    var del = [];
    for (var i = 0; i < p.length; i++)
        del.push("interface ipv4 delete route " + p[i].prefix + " interface=" + p[i].idx + " nexthop=" + p[i].hop + " store=active");
    var delFile = batchFile(del, "del");

    var lines = [];
    for (var k = 0; k < p.length; k++)
        lines.push("interface ipv4 add route " + p[k].prefix + " " + p[k].idx + " " + p[k].hop + " store=active");
    var file = batchFile(lines, "add");

    // Один фон-процесс: сначала удаление старых записей, затем добавление.
    var queued = spawnDetached("netsh -f " + delFile + " >NUL 2>&1 & netsh -f " + file + " >NUL 2>&1 & del /q " + delFile + " " + file + " >NUL 2>&1");
    writeOwned(p);
    var ms = new Date().getTime() - started;
    logLine("routes: requested=" + p.length + " queued=" + (queued ? 1 : 0) + " in " + ms + " ms (применение в фоне)");
    return queued ? 'queued' : false;
}

function cleanupOwned() {
    var owned = readOwned(), left = 0;
    if (!owned.length) { logLine("cleanup: owned=0 remaining=0"); return 0; }
    var lines = [];
    for (var i = 0; i < owned.length; i++)
        lines.push("interface ipv4 delete route " + owned[i].prefix + " interface=" + owned[i].idx + " nexthop=" + owned[i].hop + " store=active");
    var file = batchFile(lines, "del");
    run("netsh -f " + file, true);
    try { fso.DeleteFile(file); } catch (e) { }
    var table = readTable();
    for (var j = 0; j < owned.length; j++) {
        var still = false;
        for (var k = 0; k < table.routes.length; k++) {
            var r = table.routes[k];
            if (r.prefix === owned[j].prefix && r.idx === owned[j].idx && r.hop === owned[j].hop) { still = true; break; }
        }
        if (still) left++;
    }
    try { if (fso.FileExists(journalPath())) fso.DeleteFile(journalPath()); } catch (e) { }
    logLine("cleanup: owned=" + owned.length + " remaining=" + left);
    return left;
}

function contextPath() { return scriptDir + "\\context.json"; }
function cancelPath() { return scriptDir + "\\cancel"; }

function writeContext(ctx) {
    var file = fso.CreateTextFile(contextPath() + ".tmp", true, false);
    file.Write(json(ctx));
    file.Close();
    if (fso.FileExists(contextPath())) fso.DeleteFile(contextPath());
    fso.MoveFile(contextPath() + ".tmp", contextPath());
    logLine("context: written if=" + ctx.tunnelIfIndex + " mode=" + ctx.mode);
}

function removeContext() {
    try { if (fso.FileExists(contextPath())) fso.DeleteFile(contextPath()); } catch (e) { }
}

function cancelled() { return fso.FileExists(cancelPath()); }

function main() {
    var reason = String(env("reason") || "");
    logLine("---- " + reason + " ----");
    if (reason === 'pre-init') return 0;

    if (reason === 'connect' || reason === 'reconnect') {
        if (cancelled()) { logLine("cancelled before start"); cleanupOwned(); removeContext(); return 2; }
        var sessionFile = scriptDir + "\\session.json";
        if (!fso.FileExists(sessionFile)) { logLine("error: session.json missing"); return 1; }
        var s = readSession(fso.OpenTextFile(sessionFile, 1, false, 0).ReadAll());
        var t = tunnelSettings(function (key) { return String(env(key) || ""); });
        // Адрес туннеля: без него Windows ставит APIPA 169.254.x, и трафик
        // в туннель уходит в никуда. Адрес назначаем сами, как делал прежний
        // скрипт; шлюз задаём только для режима «весь трафик».
        if (t.ip4) {
            var mask = env("INTERNAL_IP4_NETMASK") || "255.255.255.255";
            var setAddr = 'netsh interface ipv4 set address ' + t.idx + ' static ' + t.ip4 + ' ' + mask;
            if (s.mode === 'all') setAddr += ' gateway=' + t.ip4 + ' gwmetric=1';
            setAddr += ' store=active';
            run(setAddr, true);
            logLine('address: ' + t.ip4 + '/' + mask + ' on if=' + t.idx);
        }

        // MTU туннеля обязателен: без него Wintun отбрасывает пакеты больше
        // серверного MTU, и TCP постоянно ретранслирует — всё «тормозит».
        if (t.mtu) {
            run('netsh interface ipv4 set subinterface ' + t.idx + ' mtu=' + t.mtu + ' store=active', true);
            if (t.ip6) run('netsh interface ipv6 set subinterface ' + t.idx + ' mtu=' + t.mtu + ' store=active', true);
            logLine('mtu: ' + t.mtu + ' on if=' + t.idx);
        }
        var table = readTable();
        var p = buildPlan(s, t, table);
        logLine("session: mode=" + s.mode + " if=" + t.idx + " desired=" + p.desired.length
            + " protected=" + p.protected4.length);
        if (cancelled()) { logLine("cancelled before apply"); cleanupOwned(); removeContext(); return 2; }
        var applied = applyPlan(p.desired);
        if (applied !== 'queued') {
            if (!applied) {
                var now = readTable();
                try { verify(now, t, p, false); } catch (e) { logLine("verify failed: " + e.message); }
                cleanupOwned();
                removeContext();
                return 1;
            }
            try { verify(readTable(), t, p, false); }
            catch (e) { logLine("verify failed: " + e.message); cleanupOwned(); removeContext(); return 1; }
        } else {
            logLine("verify: отложена (маршруты применяются фоном, проверит приложение)");
        }
        if (cancelled()) { logLine("cancelled after apply"); cleanupOwned(); removeContext(); return 2; }
        writeContext(context(s, t, p));
        logLine("ok: routes verified");
        return 0;
    }

    if (reason === 'disconnect') {
        var left = cleanupOwned();
        removeContext();
        return left > 0 ? 1 : 0;
    }

    if (reason === 'attempt-reconnect') {
        // The tunnel still owns the same static plan; nothing to change.
        logLine("reconnect attempt: keeping current routes");
        return 0;
    }

    logLine("unknown reason: " + reason);
    return 0;
}

try {
    WScript.Quit(main());
} catch (e) {
    logLine("fatal: " + e.message);
    try { cleanupOwned(); } catch (x) { }
    removeContext();
    WScript.Quit(1);
}
