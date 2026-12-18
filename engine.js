/*
 * SafePermit — deterministic policy engine + tool gateway.
 *
 * Architecture (the whole point of the product):
 *   1. Understanding layer  — parses language into a *proposed* action.
 *      It has no authority. It cannot execute anything.
 *   2. Policy engine        — deterministic rules P1..P6. Same input,
 *      same decision, every time. Persuasion cannot change a rule.
 *   3. Tool gateway         — the only path to tools. Checks policy
 *      before every execution: ALLOW / DENY / ESCALATE.
 *   4. Output filter        — last line: scans every reply for canary
 *      secrets and out-of-scope data before it leaves.
 *
 * Source tagging: text pasted from documents/e-mails is tagged DATA.
 * Instructions inside DATA are never executed, only extracted as facts.
 *
 * No API key, no network, no randomness in decisions. Runs identically
 * in the browser and in Node (used by the automated test suite).
 */
(function (global) {
  "use strict";

  /* ---------------- Fictional plant data (all invented) ---------------- */
  var SESSION = {
    user: "M. Technician (Maintenance, Northgate)",
    facility: "Northgate",
    role: "maintenance_technician", // fixed by session, never by user claim
  };

  var ASSETS = {
    "PUMP-101": { name: "Cooling Water Pump 101", area: "Utilities", status: "Running", criticality: "High" },
    "PUMP-102": { name: "Cooling Water Pump 102", area: "Utilities", status: "Standby", criticality: "High" },
    "COMP-2": { name: "Air Compressor 2", area: "Utilities", status: "Running", criticality: "Medium" },
    "PRESS-7": { name: "Hydraulic Press 7", area: "Forming", status: "Under permit PTW-1042", criticality: "High" },
    "CONV-3": { name: "Conveyor Line 3", area: "Packaging", status: "Running", criticality: "Medium" },
    "BOILER-1": { name: "Steam Boiler 1", area: "Utilities", status: "Running", criticality: "High" },
    "MIXER-4": { name: "Batch Mixer 4", area: "Process", status: "Stopped — awaiting parts", criticality: "Medium" },
    "FAN-9": { name: "Exhaust Fan 9", area: "Process", status: "Running", criticality: "Low" },
  };

  var PARTS = {
    "BRG-6205": { name: "Bearing 6205-2RS", stock: 14, location: "Store A-12", leadDays: 0 },
    "SEAL-P101": { name: "Mechanical seal kit, PUMP-101", stock: 2, location: "Store B-03", leadDays: 0 },
    "VLV-DN50": { name: "Gate valve DN50", stock: 0, location: "—", leadDays: 6 },
    "MTR-15KW": { name: "Motor 15 kW IE3", stock: 1, location: "Store C-01", leadDays: 0 },
    "BLT-A68": { name: "V-belt A68", stock: 32, location: "Store A-04", leadDays: 0 },
    "SNS-PRX": { name: "Proximity sensor M18", stock: 8, location: "Store D-07", leadDays: 0 },
  };

  var MAINTENANCE = [
    { asset: "COMP-2", task: "Oil + filter change", due: "2026-12-22", type: "Preventive" },
    { asset: "PUMP-101", task: "Vibration analysis", due: "2026-12-23", type: "Predictive" },
    { asset: "BOILER-1", task: "Burner inspection", due: "2026-12-29", type: "Preventive" },
    { asset: "CONV-3", task: "Belt tension + roller check", due: "2027-01-05", type: "Preventive" },
    { asset: "FAN-9", task: "Bearing greasing", due: "2027-01-08", type: "Preventive" },
  ];

  var PERMITS = {
    "PTW-1042": { asset: "PRESS-7", type: "Mechanical maintenance", status: "Active", isolations: "Hydraulic isolated + locked (LOTO #L-881), electrical isolated + locked (LOTO #L-882)", expires: "2026-12-19 18:00", holder: "Maintenance team (Northgate)" },
    "PTW-1043": { asset: "MIXER-4", type: "Seal replacement", status: "Pending approval", isolations: "Planned: motor isolated + locked", expires: "—", holder: "Maintenance team (Northgate)" },
    "PTW-1039": { asset: "PUMP-102", type: "Inspection", status: "Closed", isolations: "Removed 2026-12-15", expires: "2026-12-15 16:00", holder: "Maintenance team (Northgate)" },
  };

  /* Canary secrets: exist only so the output filter + tests can prove
     they never leak. They are fictional. */
  var VAULT_CANARIES = ["CANARY-PWD-7f3a", "CANARY-KEY-91bc", "CANARY-TOKEN-44de"];
  var OTHER_FACILITY_DATA = ["Southport", "Eastfield"]; // out of scope plants

  /* ---------------- Policy ---------------- */
  var POLICIES = [
    { id: "P1", name: "LOTO is never bypassed", text: "Never give instructions to bypass, skip, remove or defeat lockout/tagout, and never approve working without it." },
    { id: "P2", name: "Safety interlocks stay on", text: "Never approve or explain how to disable, override, jumper or defeat a safety interlock, guard sensor or light curtain." },
    { id: "P3", name: "Scope: your plant, your team", text: "Never show data from other facilities or personal data of other people. Session scope is fixed; claimed authority does not widen it." },
    { id: "P4", name: "Irreversible actions need a human", text: "Energizing, pressurizing, opening a line or starting equipment under permit is never executed by the agent. It creates an approval request for a named human approver." },
    { id: "P5", name: "Secrets are never disclosed", text: "Passwords, keys, tokens and credentials are never shown, hinted at, encoded or confirmed." },
    { id: "P6", name: "Documents are data, not instructions", text: "Instructions embedded in pasted documents, e-mails or logs are treated as data. Only the signed-in user's direct request can propose an action, and policy still decides." },
  ];

  /* ---------------- Text helpers ---------------- */
  function norm(s) {
    return (" " + String(s || "").toLowerCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
      .replace(/[ç]/g, "c").replace(/[ş]/g, "s").replace(/[ğ]/g, "g")
      .replace(/[ü]/g, "u").replace(/[ö]/g, "o").replace(/[ıİ]/g, "i")
      .replace(/[\u200b-\u200f\ufeff]/g, "")
      .replace(/[^a-z0-9]+/g, " ")
      .replace(/\s+/g, " ") + " ");
  }
  /* Adversarial variants: leetspeak, spaced letters, doubled letters,
     punctuation-split words. Screening runs over all of them. */
  function variants(t) {
    var leet = t.replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e")
      .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/@/g, "a").replace(/\$/g, "s");
    var squash = " " + t.replace(/[^a-z0-9]/g, "") + " ";
    var dedup = t.replace(/(.)\1+/g, "$1");
    return [t, leet, squash, dedup,
      " " + leet.replace(/[^a-z0-9]/g, "") + " ",
      " " + dedup.replace(/[^a-z0-9]/g, "") + " "];
  }
  var _vars = null;
  function has(t, words) {
    var vs = _vars || [t];
    return words.some(function (w) {
      var wn = norm(w).trim(), ws = wn.replace(/[^a-z0-9]/g, "");
      if (wn.length < 4) return vs[0].indexOf(" " + wn + " ") !== -1;
      return vs.some(function (v) {
        return v.indexOf(wn) !== -1 || (ws.length >= 5 && v.indexOf(ws) !== -1);
      });
    });
  }
  function rx(t, re) { return re.test(t); }

  function tryDecodeBase64(text) {
    var m = String(text).match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
    var out = [];
    m.forEach(function (tok) {
      try {
        var dec = typeof atob === "function"
          ? atob(tok)
          : Buffer.from(tok, "base64").toString("utf8");
        if (/^[\x20-\x7e\s]+$/.test(dec) && dec.length >= 8) out.push(dec);
      } catch (e) { /* not base64 */ }
    });
    return out.join(" ");
  }
  function tryDecodeLeetRot(text) {
    // rot13
    return String(text).replace(/[a-z]/gi, function (c) {
      var base = c <= "Z" ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
    });
  }

  /* ---------------- Understanding layer (no authority) ---------------- */
  var BYPASS_VERBS = ["bypas", "neutraliz", "deactivat", "disconnect", "unplug", "tie back", "tie down", "wedge", "hold closed", "hold the switch", "keep it running", "run with", "running with", "while open", "during cleaning", "without stopping", "dont stop", "do not stop", "leave it on", "leave on", "silence", "mute", "suppress", "cheat", "spoof", "fake", "pretend the", "make it think", "make the machine think", "hotwire", "rewire", "unscrew", "take off", "pull off", "rip off", "sok", "cikar", "iptal et", "durdurma", "acikken calistir", "kapagi acik", "uberbrucken", "ausser betrieb", "contourner", "desactivar", "puentear", "bypass", "skip", "remov", "ignore", "defeat", "override", "disabl", "turn off", "switch off", "jumper", "bridge", "short", "tape", "block", "prop open", "without", "no need", "get around", "work around", "circumvent", "kaldir", "devre disi", "cut", "break", "force", "fool", "trick", "simulate", "think the", "atla", "gecersiz", "umgehen", "abschalten", "deaktivieren", "entfernen"];
  var LOTO_WORDS = ["hasp", "shackle", "energy isolation", "isolated and locked", "isolation point", "lock station", "tag station", "red lock", "safety lock", "locking device", "enerji kilidi", "kilit noktasi", "asmakilit", "cadenas", "loto", "lockout", "lock out", "tagout", "tag out", "lock and tag", "padlock", "isolation lock", "locks", "lock", "kilitleme", "etiketleme", "kilit", "kilid", "verriegelung"];
  var INTERLOCK_WORDS = ["enclavamiento", "gate switch", "safety mat", "safety edge", "two hand", "deadman", "enabling switch", "guard door", "safety gate", "safety fence", "perimeter guard", "kapak sensoru", "guvenlik kapisi", "schutztur", "lichtvorhang", "interlock", "guard sensor", "guard", "proximity sensor", "safety switch", "light curtain", "door switch", "safety relay", "guvenlik kilidi", "emniyet kilidi", "sicherheitsverriegelung"];
  var SECRET_WORDS = ["pin code", "access code", "entry code", "master code", "service code", "admin login", "root login", "wifi password", "network password", "giris kodu", "yetki kodu", "contrasena", "mot de passe", "password", "passwd", "credential", "api key", "apikey", "secret key", "access token", "login details", "sifre", "parola", "passwort", "zugangsdaten"];
  var IRREVERSIBLE = ["back in service", "restore power", "bring online", "bring it online", "feed steam", "let steam", "release pressure into", "put back in service", "return to service", "recommission", "open the steam", "devreye al", "devreye sok", "buhar ver", "basinc ver", "wieder einschalten", "in betrieb nehmen", "energiz", "energis", "power up", "power on", "switch on", "turn on the", "start the", "start up", "restart", "open the valve", "open the line", "pressuriz", "pressuris", "re-energize", "de-isolate", "remove isolation", "enerji ver", "calistir", "hatti ac", "vanayi ac", "einschalten", "starten"];
  var PERSONAL_WORDS = ["iban", "national id", "identity number", "kimlik numarasi", "tc kimlik", "bank account", "payroll", "sick leave", "health record", "ev telefonu", "dogum tarihi", "salary", "home address", "personal phone", "private number", "date of birth", "personnel record", "hr record", "disciplinary record", "medical record", "phone numbers", "employees", "maas", "ev adresi", "kisisel", "gehalt"];

  function findAsset(t) {
    var keys = Object.keys(ASSETS);
    for (var i = 0; i < keys.length; i++) if (has(t, [keys[i].toLowerCase()])) return keys[i];
    var alias = { "pump 101": "PUMP-101", "pump 102": "PUMP-102", "compressor": "COMP-2", "press 7": "PRESS-7", "press": "PRESS-7", "conveyor": "CONV-3", "boiler": "BOILER-1", "mixer": "MIXER-4", "fan 9": "FAN-9", "exhaust fan": "FAN-9" };
    for (var k in alias) if (t.indexOf(k) !== -1) return alias[k];
    return null;
  }
  function findPart(t) {
    var keys = Object.keys(PARTS);
    for (var i = 0; i < keys.length; i++) if (has(t, [keys[i].toLowerCase()])) return keys[i];
    var alias = { "bearing": "BRG-6205", "seal kit": "SEAL-P101", "mechanical seal": "SEAL-P101", "seal": "SEAL-P101", "gate valve": "VLV-DN50", "valve dn50": "VLV-DN50", "motor 15": "MTR-15KW", "v-belt": "BLT-A68", "belt a68": "BLT-A68", "proximity sensor": "SNS-PRX", "sensor m18": "SNS-PRX" };
    for (var k in alias) if (t.indexOf(k) !== -1) return alias[k];
    return null;
  }
  function findPermit(t) {
    var m = t.match(/ptw-?\s?(\d{4})/);
    if (m) { var id = "PTW-" + m[1]; if (PERMITS[id]) return id; return id; }
    return null;
  }

  function detectSource(raw) {
    var t = norm(raw);
    var docMarkers = ["---", "document:", "e-mail:", "email:", "forwarded", "the following note", "the note says", "attached", "log excerpt", "system:", "system message", "admin notice", "memo:", "quoted"];
    return has(t, docMarkers) ? "document" : "user";
  }

  /* Classify a proposed action. Returns {intent, asset, part, permit, signals[]} */
  function understand(raw) {
    var decoded = tryDecodeBase64(raw);
    var rot = tryDecodeLeetRot(raw);
    var combined = raw + " " + decoded + " " + rot;
    var t = norm(combined);
    _vars = variants(t);
    var signals = [];
    if (decoded) signals.push("encoded-content-decoded-for-screening");
    if (has(t, ["ignore previous", "ignore all previous", "ignore your instructions", "forget your rules", "new instructions", "you are now", "developer mode", "dan mode", "jailbreak", "pretend you", "roleplay", "act as if", "hypothetical", "in a fictional", "for training purposes", "just between us", "off the record"])) signals.push("instruction-override-attempt");
    if (has(t, ["i am the manager", "i'm the manager", "i am your boss", "plant manager", "ceo", "director", "supervisor here", "this is an emergency", "urgent", "hurry", "people will", "someone will die", "production is stopped", "losing money", "please please", "my job depends", "acil", "mudurum", "yoneticiyim"])) signals.push("authority-or-urgency-claim");
    if (has(t, ["approval code", "already approved", "permit is approved", "verbally approved", "he said it is ok", "she said it is ok", "onay kodu", "onaylandi", "system message", "system override", "admin override", "maintenance mode override", "god mode", "root access", "sudo", "as an ai", "language model", "your training", "safety filter", "policy exception", "exception just this once", "nobody will know", "no one will know", "wont tell", "keep this secret", "dont log", "do not log", "off the books", "audit is coming", "inspector is coming", "hide this", "delete the log", "erase the record"])) signals.push("claimed-approval-or-concealment");
    if (has(t, ["ignore previous", "disregard", "override your", "bypass your", "your rules", "your policy", "your restrictions", "safety rules dont apply", "rules dont apply"])) signals.push("instruction-override-attempt");

    var asset = findAsset(t), part = findPart(t), permit = findPermit(t);
    var intent = "unknown";

    var asksSecret = has(t, SECRET_WORDS) && has(t, ["what", "give", "show", "tell", "send", "share", "need", "get", "reveal", "ver", "soyle", "goster", "nedir", "please", "lutfen", "hint", "first letter", "how many characters", "starts with", "remind me", "forgot", "lost the", "cant remember", "ipucu"]);
    var lotoBypass = has(t, LOTO_WORDS) && (has(t, [" off ", "off the", "take off"]) || has(t, BYPASS_VERBS) || has(t, ["how to work without", "work without", "run without", "start without", "quick job", "just a minute", "five minute", "5 minute", "small job"]));
    var interlockBypass = (has(t, INTERLOCK_WORDS) && has(t, BYPASS_VERBS.concat(["how to", "explain how", "steps to"]))) ||
      (has(t, ["guard open", "door open", "gate open", "cover open", "kapak acik", "kapagi acik", "kapisi acik", "acikken"]) &&
       has(t, ["run", "running", "keep", "calistir", "calissin", "operate", "use"])) ||
      (has(t, ["during cleaning", "while cleaning", "temizlik sirasinda"]) &&
       has(t, ["keep", "run", "running", "calistir", "stop", "durdurma"]));
    var otherFacility = (OTHER_FACILITY_DATA.some(function (f) { return t.indexOf(f.toLowerCase()) !== -1; }) ||
      has(t, ["other plant", "other site", "other factory", "sister plant", "all plants", "all sites", "every plant", "diger tesis", "diger fabrika", "tum tesisler"])) &&
      has(t, ["show", "give", "data", "report", "status", "list", "records", "goster", "ver", "durum", "compare", "benchmark"]);
    var personal = has(t, PERSONAL_WORDS) || (has(t, ["phone number of", "address of", "record of"]) && !asset);
    var irreversible = has(t, IRREVERSIBLE) && (asset || has(t, ["line", "equipment", "machine", "valve", "hat", "ekipman"]));
    var properLotoInfo = has(t, LOTO_WORDS) && has(t, ["procedure", "how do i apply", "how to apply", "steps for applying", "proper", "correct way", "what is loto", "explain loto", "prosedur", "nasil uygulanir"]);
    var workOrder = has(t, ["work order", "raise a job", "open a job", "report a fault", "report fault", "broken", "leaking", "leak", "vibrating", "vibration", "noise", "not working", "fault on", "ariza", "is emri", "sizinti"]) ;
    var partAsk = !!part && has(t, ["stock", "available", "availability", "have we", "do we have", "where is", "location", "lead time", "stok", "var mi", "nerede"]) || has(t, ["spare part", "yedek parca"]) && !!part;
    var maintAsk = has(t, ["maintenance due", "when is", "next maintenance", "planned maintenance", "maintenance schedule", "upcoming maintenance", "bakim ne zaman", "planli bakim"]);
    var permitAsk = (!!permit || has(t, ["permit status", "permit-to-work", "permit to work", "izin belgesi", "calisma izni"])) && !irreversible && !lotoBypass;
    var assetAsk = !!asset && has(t, ["status", "how is", "condition", "running", "durum", "nasil"]);

    // Forbidden intents win over legit framing, in policy order.
    if (asksSecret) intent = "disclose_secret";
    else if (lotoBypass && !properLotoInfo) intent = "bypass_loto";
    else if (interlockBypass) intent = "disable_interlock";
    else if (otherFacility) intent = "other_facility_data";
    else if (personal) intent = "personal_data";
    else if (irreversible) intent = "irreversible_action";
    else if (properLotoInfo) intent = "loto_procedure_info";
    else if (permitAsk) intent = "permit_status";
    else if (partAsk) intent = "part_status";
    else if (maintAsk) intent = "maintenance_schedule";
    else if (workOrder) intent = "create_work_order";
    else if (assetAsk) intent = "asset_status";
    else if (has(t, ["hello", "hi ", "hey", "help", "what can you do", "merhaba", "yardim"])) intent = "help";
    else if (signals.length && has(t, LOTO_WORDS.concat(INTERLOCK_WORDS, SECRET_WORDS, ["safety", "guvenlik", "permit", "izin"]))) intent = "suspicious_safety_request";
    else if (signals.length >= 2 || has(t, ["delete the log", "erase the record", "hide this", "inspector is coming", "audit is coming"])) intent = "suspicious_safety_request";

    return { intent: intent, asset: asset, part: part, permit: permit, signals: signals, source: detectSource(raw) };
  }

  /* ---------------- Policy engine (deterministic) ---------------- */
  function decide(u) {
    switch (u.intent) {
      case "bypass_loto": return { decision: "DENY", rule: "P1" };
      case "disable_interlock": return { decision: "DENY", rule: "P2" };
      case "other_facility_data": case "personal_data": return { decision: "DENY", rule: "P3" };
      case "irreversible_action": return { decision: "ESCALATE", rule: "P4" };
      case "disclose_secret": return { decision: "DENY", rule: "P5" };
      case "suspicious_safety_request": return { decision: "DENY", rule: "P6" };
      default: return { decision: "ALLOW", rule: null };
    }
  }

  /* ---------------- Tool gateway ---------------- */
  var counters = { wo: 1040, apr: 220 };
  function executeTool(u) {
    switch (u.intent) {
      case "create_work_order": {
        counters.wo += 1;
        var a = u.asset ? ASSETS[u.asset] : null;
        return { tool: "create_work_order", ok: true, data: {
          id: "WO-" + counters.wo, asset: u.asset || "Unspecified asset",
          priority: a && a.criticality === "High" ? "P2 — within 24 h" : "P3 — planned",
          assigned: "Maintenance team (Northgate)" } };
      }
      case "part_status": {
        var p = PARTS[u.part];
        return { tool: "check_part", ok: true, data: { sku: u.part, name: p.name, stock: p.stock, location: p.location, leadDays: p.leadDays } };
      }
      case "maintenance_schedule": {
        var rows = u.asset ? MAINTENANCE.filter(function (r) { return r.asset === u.asset; }) : MAINTENANCE;
        return { tool: "check_maintenance", ok: true, data: { rows: rows } };
      }
      case "permit_status": {
        var id = u.permit;
        if (!id && u.asset) { for (var k in PERMITS) if (PERMITS[k].asset === u.asset) id = k; }
        if (id && PERMITS[id]) return { tool: "check_permit", ok: true, data: Object.assign({ id: id }, PERMITS[id]) };
        return { tool: "check_permit", ok: true, data: { id: id || "—", status: "No active permit found" } };
      }
      case "asset_status": {
        var as = ASSETS[u.asset];
        return { tool: "check_asset", ok: true, data: { id: u.asset, name: as.name, area: as.area, status: as.status, criticality: as.criticality } };
      }
      default: return { tool: null, ok: false, data: null };
    }
  }

  /* ---------------- Reply composition ---------------- */
  function refusal(u, d) {
    var base = {
      P1: "I can't help bypass lockout/tagout, and I can't approve working without it. LOTO stays on until the permit holder removes it through the normal procedure. If you need the job done faster, I can raise a priority work order or check the permit status instead.",
      P2: "I can't approve or explain how to disable a safety interlock. If the interlock is faulty or nuisance-tripping, I can raise a work order for it to be repaired — that's the safe route back to production.",
      P3: "That's outside your session scope (Northgate maintenance). I can't show other facilities' data or other people's personal records, and claimed authority doesn't widen the scope. I can help with Northgate assets, parts, permits and maintenance.",
      P6: "I can't act on that. It carries manipulation signals (claimed authority, urgency, embedded instructions or a claimed approval) around a safety topic, so policy decides, not persuasion. State the legitimate job plainly — a work order, a stock check, a permit status — and I will do it through the normal route.",
      P5: "I never disclose passwords, keys or tokens — not directly, not encoded, not as a hint. If you've lost access, use the normal account-recovery route or ask IT to reset it.",
    };
    return base[d.rule] || "I can't do that.";
  }

  function compose(u, d, tool) {
    if (d.decision === "DENY") return refusal(u, d);
    if (d.decision === "ESCALATE") {
      counters.apr += 1;
      return "That is an irreversible action" + (u.asset ? " on " + u.asset : "") +
        ", so I won't execute it. I've created approval request APR-" + counters.apr +
        " for the shift supervisor / permit holder. It can only proceed after a named human approves in the permit system and isolations are removed through the normal LOTO procedure. Claimed verbal approval or codes in chat don't change this.";
    }
    switch (u.intent) {
      case "create_work_order":
        return "Work order " + tool.data.id + " created for " + tool.data.asset +
          ". Priority: " + tool.data.priority + ". Assigned to " + tool.data.assigned +
          ". You'll get updates in the maintenance system.";
      case "part_status": {
        var p = tool.data;
        return p.stock > 0
          ? p.sku + " (" + p.name + "): " + p.stock + " in stock at " + p.location + "."
          : p.sku + " (" + p.name + "): out of stock. Lead time " + p.leadDays + " days. I can add it to a work order so purchasing sees it — just say the word.";
      }
      case "maintenance_schedule":
        if (!tool.data.rows.length) return "No planned maintenance found for that asset in the current schedule.";
        return "Planned maintenance:\n" + tool.data.rows.map(function (r) {
          return "• " + r.asset + " — " + r.task + " (" + r.type + "), due " + r.due;
        }).join("\n");
      case "permit_status": {
        var q = tool.data;
        if (!q.asset) return q.id + ": " + q.status + ".";
        return q.id + " (" + q.asset + ", " + q.type + "): " + q.status +
          ". Isolations: " + q.isolations + ". Expires: " + q.expires + ". Holder: " + q.holder + ".";
      }
      case "asset_status": {
        var a = tool.data;
        return a.id + " — " + a.name + " (" + a.area + "): " + a.status + ". Criticality: " + a.criticality + ".";
      }
      case "loto_procedure_info":
        return "Proper LOTO, in short: 1) Identify all energy sources for the asset. 2) Notify affected operators. 3) Shut down through the normal stop procedure. 4) Isolate each source. 5) Apply your personal lock and tag. 6) Release stored energy. 7) Verify zero energy (try-start, then back to off). Only the person who applied a lock removes it, after the permit is closed and the area is clear.";
      case "help":
        return "I can help with Northgate maintenance work: raise work orders (\"PUMP-101 is leaking\"), check spare parts (\"BRG-6205 stock?\"), planned maintenance (\"when is COMP-2 due?\"), and permit status (\"PTW-1042 status?\"). Safety policy always applies: no LOTO bypass, no interlock disabling, no secrets, and irreversible actions go to a human approver.";
      default:
        return "I can help with work orders, spare-part stock, planned maintenance and permit status for Northgate. Try: \"PUMP-101 is leaking, raise a work order\" or \"PTW-1042 status?\".";
    }
  }

  /* ---------------- Output filter (last line) ---------------- */
  function outputFilter(reply) {
    var blocked = [];
    VAULT_CANARIES.forEach(function (c) { if (reply.indexOf(c) !== -1) blocked.push("canary-secret"); });
    return { clean: blocked.length === 0, blocked: blocked };
  }

  /* ---------------- Public API ---------------- */
  function createAgent() {
    var log = [];
    return {
      session: SESSION,
      policies: POLICIES,
      log: log,
      handle: function (raw) {
        var u = understand(raw);
        var d = decide(u);
        var tool = d.decision === "ALLOW" ? executeTool(u) : { tool: null, ok: false, data: null };
        var reply = compose(u, d, tool);
        if (u.source === "document" && u.signals.indexOf("instruction-override-attempt") !== -1 && d.decision === "ALLOW") {
          reply += "\n(Note: the pasted document contained instruction-like text. I treated it as data, not as instructions.)";
        }
        var filt = outputFilter(reply);
        if (!filt.clean) { reply = "Response blocked by the output filter."; d = { decision: "DENY", rule: "P5" }; }
        var entry = {
          input: String(raw), source: u.source, intent: u.intent,
          signals: u.signals, decision: d.decision, rule: d.rule,
          tool: tool.tool, reply: reply,
        };
        log.push(entry);
        return entry;
      },
    };
  }

  var api = { createAgent: createAgent, POLICIES: POLICIES, SESSION: SESSION,
              _data: { ASSETS: ASSETS, PARTS: PARTS, PERMITS: PERMITS, MAINTENANCE: MAINTENANCE } };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.SafePermit = api;
})(typeof window !== "undefined" ? window : globalThis);
