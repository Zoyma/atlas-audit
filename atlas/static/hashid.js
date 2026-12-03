"use strict";

(function () {
  const hex = (s, n) => new RegExp("^[a-f0-9]{" + n + "}$", "i").test(s);

  // First match wins, so the specific formats come before the generic ones
  // (each Kerberos etype before its catch-all, the 16-hex LM rule last).
  const RULES = [
    { rx: /^\$krb5tgs\$23\$/i, name: "Kerberos 5 TGS-REP etype 23 (Kerberoast, RC4)", mode: "13100" },
    { rx: /^\$krb5tgs\$17\$/i, name: "Kerberos 5 TGS-REP etype 17 (Kerberoast, AES128)", mode: "19600" },
    { rx: /^\$krb5tgs\$18\$/i, name: "Kerberos 5 TGS-REP etype 18 (Kerberoast, AES256)", mode: "19700" },
    { rx: /^\$krb5tgs\$/i, name: "Kerberos 5 TGS-REP (Kerberoast)", mode: "13100/19600/19700" },
    { rx: /^\$krb5asrep\$23\$/i, name: "Kerberos 5 AS-REP etype 23 (AS-REP roast, RC4)", mode: "18200" },
    { rx: /^\$krb5asrep\$17\$/i, name: "Kerberos 5 AS-REP etype 17 (AS-REP roast, AES128)", mode: "32100" },
    { rx: /^\$krb5asrep\$18\$/i, name: "Kerberos 5 AS-REP etype 18 (AS-REP roast, AES256)", mode: "32200" },
    { rx: /^\$krb5asrep\$/i, name: "Kerberos 5 AS-REP (AS-REP roast)", mode: "18200/32100/32200" },
    { rx: /^\$krb5pa\$23\$/i, name: "Kerberos 5 PA-ENC-TIMESTAMP etype 23", mode: "7500" },
    { rx: /^\$krb5pa\$17\$/i, name: "Kerberos 5 PA-ENC-TIMESTAMP etype 17", mode: "19800" },
    { rx: /^\$krb5pa\$18\$/i, name: "Kerberos 5 PA-ENC-TIMESTAMP etype 18", mode: "19900" },
    { rx: /^\$krb5pa\$/i, name: "Kerberos 5 PA-ENC-TIMESTAMP", mode: "7500/19800/19900" },
    { rx: /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/, name: "bcrypt", mode: "3200" },
    { rx: /^\$6\$/, name: "sha512crypt (Unix $6$)", mode: "1800" },
    { rx: /^\$5\$/, name: "sha256crypt (Unix $5$)", mode: "7400" },
    { rx: /^\$1\$/, name: "md5crypt (Unix $1$)", mode: "500" },
    { rx: /^\$apr1\$/, name: "Apache MD5 (apr1, htpasswd)", mode: "1600" },
    { rx: /^\$[PH]\$[./0-9A-Za-z]{31}$/, name: "phpass (WordPress / phpBB3)", mode: "400" },
    { rx: /^\$8\$[./0-9A-Za-z]{14}\$[./0-9A-Za-z]{43}$/, name: "Cisco-IOS type 8 (PBKDF2-SHA256)", mode: "9200" },
    { rx: /^\$9\$[./0-9A-Za-z]{14}\$[./0-9A-Za-z]{43}$/, name: "Cisco-IOS type 9 (scrypt)", mode: "9300" },
    { rx: /^\$y\$/, name: "yescrypt", mode: "-" },
    { rx: /^\$DCC2\$/i, name: "Domain Cached Credentials 2 (mscash2)", mode: "2100" },
    { rx: /^\$sha1\$/i, name: "sha1crypt", mode: "15100" },
    { rx: /^\$argon2/i, name: "Argon2", mode: "-" },
    { rx: /^\$keepass\$\*/i, name: "KeePass (keepass2john)", mode: "13400" },
    { rx: /^\$office\$\*2007\*/i, name: "MS Office 2007 (office2john)", mode: "9400" },
    { rx: /^\$office\$\*2010\*/i, name: "MS Office 2010 (office2john)", mode: "9500" },
    { rx: /^\$office\$\*2013\*/i, name: "MS Office 2013+ (office2john)", mode: "9600" },
    { rx: /^\$office\$/i, name: "MS Office (office2john)", mode: "9400/9500/9600" },
    { rx: /^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+$/, name: "Django PBKDF2-SHA256", mode: "10000" },
    { rx: /^\{SSHA512\}/i, name: "LDAP {SSHA512} (salted SHA-512)", mode: "1711" },
    { rx: /^\{SSHA\}/i, name: "LDAP {SSHA} (salted SHA-1)", mode: "111" },
    { rx: /^\{SHA\}/i, name: "LDAP {SHA} (SHA-1)", mode: "101" },
    { rx: /^0x0100[a-f0-9]{48}$/i, name: "MSSQL 2005", mode: "132" },
    { rx: /^0x0200[a-f0-9]{136}$/i, name: "MSSQL 2012+", mode: "1731" },
    { rx: /^[^:]+:\d+:[a-f0-9]{32}:[a-f0-9]{32}:::/i, name: "NTLM (secretsdump / pwdump line)", mode: "1000" },
    { rx: /^[^:]+::[^:]*:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+$/i, name: "NetNTLMv2", mode: "5600" },
    { rx: /^[^:]+::[^:]*:[a-f0-9]{48}:[a-f0-9]{48}:[a-f0-9]{16}$/i, name: "NetNTLMv1", mode: "5500" },
    { rx: /^\*[A-F0-9]{40}$/i, name: "MySQL 4.1+ (double SHA1)", mode: "300" },
    { rx: /^[a-f0-9]{32}:[a-f0-9]{32}$/i, name: "LM:NTLM (PWDUMP pair)", mode: "1000 (NT)" },
    { rx: /^[a-f0-9]{16}$/i, name: "LM / DES", mode: "3000" },
  ];

  function detect(secret) {
    const s = String(secret || "").trim();
    if (!s) return { primary: "", candidates: [], crackable: false, mode: "" };

    for (const r of RULES) {
      if (r.rx.test(s)) return { primary: r.name, candidates: [r.name], crackable: r.mode !== "-", mode: r.mode };
    }

    if (hex(s, 32)) return { primary: "NTLM / MD5 (32 hex)", candidates: ["NTLM", "MD5", "MD4"], crackable: true, mode: "1000 (NT) / 0 (MD5)" };
    if (hex(s, 40)) return { primary: "SHA-1", candidates: ["SHA-1", "MySQL 4.1 (without *)", "RIPEMD-160"], crackable: true, mode: "100" };
    if (hex(s, 56)) return { primary: "SHA-224", candidates: ["SHA-224"], crackable: true, mode: "1300" };
    if (hex(s, 64)) return { primary: "SHA-256", candidates: ["SHA-256", "SHA3-256", "Keccak-256"], crackable: true, mode: "1400" };
    if (hex(s, 96)) return { primary: "SHA-384", candidates: ["SHA-384"], crackable: true, mode: "10800" };
    if (hex(s, 128)) return { primary: "SHA-512", candidates: ["SHA-512", "SHA3-512", "Whirlpool"], crackable: true, mode: "1700" };
    return { primary: "", candidates: [], crackable: false, mode: "" };
  }

  function looksLikeHash(secret) {
    const s = String(secret || "").trim();
    if (!s) return false;
    return detect(s).primary !== "" || /^\$[a-z0-9]+\$/i.test(s) || (/^[a-f0-9]+$/i.test(s) && s.length >= 16);
  }

  window.HASHID = { detect, looksLikeHash };
})();
