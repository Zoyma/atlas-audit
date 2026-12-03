"use strict";

// CVSS calculators for the finding editor. 3.1 uses the formulas of the FIRST
// CVSS v3.1 specification; 4.0 ports the official FIRST CVSS v4.0 algorithm
// with the RedHatProductSecurity cvss-v4-calculator lookup data (see score40).
(function () {

  const M31 = [
    { k: "AV", label: "Attack vector", opts: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
    { k: "AC", label: "Attack complexity", opts: [["L", "Low"], ["H", "High"]] },
    { k: "PR", label: "Privileges required", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
    { k: "UI", label: "User interaction", opts: [["N", "None"], ["R", "Required"]] },
    { k: "S", label: "Scope", opts: [["U", "Unchanged"], ["C", "Changed"]] },
    { k: "C", label: "Confidentiality", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "I", label: "Integrity", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "A", label: "Availability", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  ];
  const DEF31 = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" };

  const M40 = [
    { k: "AV", label: "Attack vector", opts: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
    { k: "AC", label: "Attack complexity", opts: [["L", "Low"], ["H", "High"]] },
    { k: "AT", label: "Attack requirements", opts: [["N", "None"], ["P", "Present"]] },
    { k: "PR", label: "Privileges required", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
    { k: "UI", label: "User interaction", opts: [["N", "None"], ["P", "Passive"], ["A", "Active"]] },
    { k: "VC", label: "Confidentiality (vulnerable system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "VI", label: "Integrity (vulnerable system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "VA", label: "Availability (vulnerable system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "SC", label: "Confidentiality (subsequent system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "SI", label: "Integrity (subsequent system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
    { k: "SA", label: "Availability (subsequent system)", opts: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  ];
  const DEF40 = { AV: "N", AC: "L", AT: "N", PR: "N", UI: "N", VC: "H", VI: "H", VA: "H", SC: "N", SI: "N", SA: "N" };

  function metrics(version) { return version === "4.0" ? M40 : M31; }
  function defaults(version) { return Object.assign({}, version === "4.0" ? DEF40 : DEF31); }

  function toVector(version, m) {
    const order = metrics(version).map((x) => x.k);
    const head = version === "4.0" ? "CVSS:4.0" : "CVSS:3.1";
    return head + "/" + order.map((k) => k + ":" + (m[k] || defaults(version)[k])).join("/");
  }
  function parse(vector) {
    const out = {};
    let version = "3.1";
    String(vector || "").split("/").forEach((part) => {
      const [k, v] = part.split(":");
      if (k === "CVSS") version = v;
      else if (k && v) out[k] = v;
    });
    return { version, metrics: out };
  }

  function roundup(x) {
    const i = Math.round(x * 100000);
    return (i % 10000 === 0) ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
  }

  function score31(m) {
    m = Object.assign(defaults("3.1"), m);
    const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
    const AC = { L: 0.77, H: 0.44 }[m.AC];
    const UI = { N: 0.85, R: 0.62 }[m.UI];
    const scopeChanged = m.S === "C";
    const PR = (scopeChanged ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[m.PR];
    const imp = { H: 0.56, L: 0.22, N: 0 };
    const C = imp[m.C], I = imp[m.I], A = imp[m.A];
    if ([AV, AC, UI, PR, C, I, A].some((v) => v == null)) return null;
    const iss = 1 - (1 - C) * (1 - I) * (1 - A);
    const impact = scopeChanged
      ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
      : 6.42 * iss;
    const expl = 8.22 * AV * AC * PR * UI;
    let base;
    if (impact <= 0) base = 0;
    else base = roundup(Math.min((scopeChanged ? 1.08 : 1) * (impact + expl), 10));
    return { score: base, exact: true };
  }

  // CVSS v4.0 base score: a faithful port of the official algorithm (FIRST
  // CVSS v4.0 specification) as implemented by the reference calculator,
  // RedHatProductSecurity/cvss-v4-calculator. The macro-vector lookup table and
  // the max-vector / max-severity data below are that calculator's data,
  // generated from it rather than typed by hand. Only the base metrics are
  // scored (CVSS-B), which is what the form exposes: E=A, CR/IR/AR=H and no
  // modified metrics.
  const LOOKUP40 = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3,
    "000111": 8.7, "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3, "001101": 9.2, "001110": 8.9,
    "001111": 8.1, "001120": 8.1, "001121": 6.5, "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
    "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3,
    "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6,
    "100111": 7.4, "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6, "101101": 7.6, "101110": 7.4,
    "101111": 5.8, "101120": 5.9, "101121": 5, "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3,
    "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4,
    "200111": 6.1, "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2, "201101": 5.7, "201110": 5.5,
    "201111": 4.1, "201120": 4.6, "201121": 1.9, "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1
  };

  const MAX_COMPOSED40 = {
    eq1: { 0: ["AV:N/PR:N/UI:N/"], 1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"], 2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"] },
    eq2: { 0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"] },
    eq3: {  // [eq3][eq6]
      0: { 0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"], 1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"] },
      1: { 0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"], 1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"] },
      2: { 1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"] },
    },
    eq4: { 0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"] },
    eq5: { 0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"] },
  };

  const MAX_SEVERITY40 = {
    eq1: { 0: 1, 1: 4, 2: 5 }, eq2: { 0: 1, 1: 2 },
    eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
    eq4: { 0: 6, 1: 5, 2: 4 }, eq5: { 0: 1, 1: 1, 2: 1 },
  };

  const LEVELS40 = {
    AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 }, PR: { N: 0.0, L: 0.1, H: 0.2 }, UI: { N: 0.0, P: 0.1, A: 0.2 },
    AC: { L: 0.0, H: 0.1 }, AT: { N: 0.0, P: 0.1 },
    VC: { H: 0.0, L: 0.1, N: 0.2 }, VI: { H: 0.0, L: 0.1, N: 0.2 }, VA: { H: 0.0, L: 0.1, N: 0.2 },
    SC: { H: 0.1, L: 0.2, N: 0.3 }, SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 }, SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
    CR: { H: 0.0, M: 0.1, L: 0.2 }, IR: { H: 0.0, M: 0.1, L: 0.2 }, AR: { H: 0.0, M: 0.1, L: 0.2 },
  };
  const DIST40 = ["AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"];

  const _maxParsed = {};
  function parseMax(s) {
    if (!_maxParsed[s]) {
      const out = {};
      s.split("/").forEach((part) => { const [k, v] = part.split(":"); if (k && v) out[k] = v; });
      _maxParsed[s] = out;
    }
    return _maxParsed[s];
  }

  // The reference uses Python's max(), which keeps the first argument when the
  // second is not larger (so NaN only wins when it comes first).
  function pyMax(a, b) { return b > a ? b : a; }

  function macroVector40(v) {
    const eq1 = (v.AV === "N" && v.PR === "N" && v.UI === "N") ? 0
      : ((v.AV === "N" || v.PR === "N" || v.UI === "N") && v.AV !== "P") ? 1 : 2;
    const eq2 = (v.AC === "L" && v.AT === "N") ? 0 : 1;
    const eq3 = (v.VC === "H" && v.VI === "H") ? 0
      : (v.VC === "H" || v.VI === "H" || v.VA === "H") ? 1 : 2;
    const eq4 = (v.MSI === "S" || v.MSA === "S") ? 0
      : (v.SC === "H" || v.SI === "H" || v.SA === "H") ? 1 : 2;
    const eq5 = v.E === "A" ? 0 : v.E === "P" ? 1 : 2;
    const eq6 = ((v.CR === "H" && v.VC === "H") || (v.IR === "H" && v.VI === "H") ||
      (v.AR === "H" && v.VA === "H")) ? 0 : 1;
    return [eq1, eq2, eq3, eq4, eq5, eq6];
  }

  function score40(m) {
    m = Object.assign(defaults("4.0"), m);
    if (M40.some((def) => !def.opts.some(([val]) => val === m[def.k]))) return null;
    if (["VC", "VI", "VA", "SC", "SI", "SA"].every((k) => m[k] === "N")) return { score: 0, exact: true };
    // Base metrics only: threat and environmental metrics take their defaults.
    const v = Object.assign({}, m, { E: "A", CR: "H", IR: "H", AR: "H", MSI: "X", MSA: "X" });

    const [eq1, eq2, eq3, eq4, eq5, eq6] = macroVector40(v);
    const key = (a) => a.join("");
    const look = (a) => { const s = LOOKUP40[key(a)]; return s == null ? NaN : s; };
    let value = LOOKUP40[key([eq1, eq2, eq3, eq4, eq5, eq6])];

    const next1 = look([eq1 + 1, eq2, eq3, eq4, eq5, eq6]);
    const next2 = look([eq1, eq2 + 1, eq3, eq4, eq5, eq6]);
    let next36;
    if (eq3 === 0 && eq6 === 0) {
      next36 = pyMax(look([eq1, eq2, eq3, eq4, eq5, eq6 + 1]), look([eq1, eq2, eq3 + 1, eq4, eq5, eq6]));
    } else if (eq3 === 1 && eq6 === 0) {
      next36 = look([eq1, eq2, eq3, eq4, eq5, eq6 + 1]);
    } else if (eq6 === 1 && (eq3 === 0 || eq3 === 1)) {
      next36 = look([eq1, eq2, eq3 + 1, eq4, eq5, eq6]);
    } else {
      next36 = look([eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1]);
    }
    const next4 = look([eq1, eq2, eq3, eq4 + 1, eq5, eq6]);
    const next5 = look([eq1, eq2, eq3, eq4, eq5 + 1, eq6]);

    // Severity distance to the first max vector of this macro vector that the
    // vector does not exceed (the last one if none qualifies, as the reference does).
    const C = MAX_COMPOSED40;
    let d = null;
    search:
    for (const a of C.eq1[eq1]) for (const b of C.eq2[eq2]) for (const c of C.eq3[eq3][eq6])
      for (const e4 of C.eq4[eq4]) for (const e5 of C.eq5[eq5]) {
        const mx = parseMax(a + b + c + e4 + e5);
        d = {};
        DIST40.forEach((k) => { d[k] = LEVELS40[k][v[k]] - LEVELS40[k][mx[k]]; });
        if (!DIST40.some((k) => d[k] < 0)) break search;
      }

    const cur1 = d.AV + d.PR + d.UI;
    const cur2 = d.AC + d.AT;
    const cur36 = d.VC + d.VI + d.VA + d.CR + d.IR + d.AR;
    const cur4 = d.SC + d.SI + d.SA;
    const step = 0.1;
    const S = MAX_SEVERITY40;
    const parts = [
      [value - next1, cur1 / (S.eq1[eq1] * step)],
      [value - next2, cur2 / (S.eq2[eq2] * step)],
      [value - next36, cur36 / (S.eq3eq6[eq3][eq6] * step)],
      [value - next4, cur4 / (S.eq4[eq4] * step)],
      [value - next5, 0],
    ];
    let n = 0, sum = 0;
    parts.forEach(([avail, pct]) => { if (avail >= 0) { n++; sum += avail * pct; } });
    value -= n === 0 ? 0 : sum / n;
    value = Math.min(10, Math.max(0, value));
    return { score: Math.round(value * 10) / 10, exact: true };
  }

  function band(score) {
    if (score == null) return { sev: "info", name: "—" };
    if (score <= 0) return { sev: "info", name: "None" };
    if (score < 4) return { sev: "low", name: "Low" };
    if (score < 7) return { sev: "med", name: "Medium" };
    if (score < 9) return { sev: "high", name: "High" };
    return { sev: "crit", name: "Critical" };
  }

  function evaluate(version, m) {
    const r = version === "4.0" ? score40(m) : score31(m);
    if (!r) return null;
    const b = band(r.score);
    return { version, vector: toVector(version, m), score: r.score, exact: r.exact,
      severity: b.sev, severityName: b.name };
  }

  window.CVSS = { metrics, defaults, toVector, parse, evaluate, band, score31, score40 };
})();
