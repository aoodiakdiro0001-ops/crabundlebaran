# crabundlebaran - CRA evidence from the lockfiles you already have

**The EU Cyber Resilience Act's 24-hour early warning for actively exploited vulnerabilities is in force, with fines up to €15M or 2.5% of revenue and a ten-year retention duty for SBOM and VEX evidence. This generates that evidence folder from your lockfiles, matches it against OSV and CISA KEV for free, and prints the reporting clock.**

```bash
go build -o crabundlebaran .
./crabundlebaran release --version v1.0.0 --root .
./crabundlebaran kev-watch --dir cra-evidence
./crabundlebaran vex add --cve CVE-2026-1234 --product pkg:npm/lodash@4.17.21 --status not_affected
```

Go 1.22+ standard library only. No API key, no Terraform Cloud, no account.

## The problem it solves

A regulator asks for a software bill of materials, the vulnerability state of every component, the VEX decisions, and proof the archive was not altered. Doing that by hand per release is a compliance project. Doing it from `package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum` and `uv.lock` is a command.

## What you get

- **`release --version vX`** - writes `cra-evidence/vX/`:
  - `sbom.cdx.json` - CycloneDX **1.6** from all five lockfiles (walking the tree, skipping `.git`, `node_modules`, `vendor`, `target`);
  - `vulnerabilities.json` - OSV matches (batch API, details cached) joined with the CISA KEV catalog;
  - `kev-report.md` - the **24-hour** early-warning deadline and a report template per KEV hit;
  - `openvex.json` - an OpenVEX document;
  - `MANIFEST.sha256` - a SHA-256 of every file, for the ten-year retention proof;
  - `README.md` - sources and retention note.
  - Exits **1** when a KEV match exists so CI sees it.
- **`kev-watch --dir`** - re-checks stored evidence against today's KEV (cached for a day) and prints the deadline; exits 1 on a hit.
- **`vex add --cve --product --status`** - upserts an OpenVEX statement (`not_affected` defaults to `vulnerable_code_not_present`), bumps the version, and re-hashes the manifest.
- **`--offline`** - no network: the SBOM, the archive and the manifest are still produced.
- Free sources only: OSV.dev and the CISA KEV JSON, no key.

## Proof from this build

```
$ go vet ./...          (clean)
$ go test ./...         ok  github.com/aoodiakdiro0001-ops/crabundlebaran
```

**22/22 Go tests pass**: the five lockfile parsers, an unsupported lockfile, tree scanning that skips `node_modules`, the SBOM metadata, purl splitting and OSV query construction, CVE extraction and KEV parsing, finding joins (sorted, KEV flagged), OpenVEX upsert with the default justification and an invalid status, VEX round trip, the evidence folder plus manifest verification, the KEV cache (second read after the server is gone), OSV batch + details through an `httptest` server, an offline release end to end, a missing lockfile, `vex add` re-hashing the manifest, `kev-watch --offline` using recorded verdicts, and the clean KEV report.

## Requirements

Go 1.22+ to build. Nothing at runtime.

## Honest scope

- It produces evidence, not a legal opinion: the CRA duties are yours to interpret.
- OSV and KEV are best-effort public sources: an empty finding means "not listed there", not "not vulnerable".
- The 24-hour clock starts when you become aware, not when this runs: the report is a template.
- `pnpm-lock.yaml` is parsed line by line (pnpm v6/v9 layout), not with a full YAML parser.
- VEX justifications are recorded as you state them - the tool does not judge them.
- The proxy/verdict fields are not KEV-signed: `kev-watch` re-checks them.

---

# العربية - crabundlebaran

**قانون المرونة السيبرانية الأوروبي (CRA) يفرض إبلاغاً مبكراً خلال 24 ساعة عن الثغرات المستغلة فعلياً، مع غرامات تصل إلى 15 مليون يورو أو 2.5% من الإيراد، وحفظ أدلة SBOM وVEX عشر سنوات. هذه الأداة تبني مجلد الأدلة من ملفات القفل الموجودة لديك، وتطابقها مع OSV وCISA KEV مجاناً، وتطبع مؤقّت الإبلاغ.**

- **`release --version vX`**: يولّد `cra-evidence/vX/` وفيها `sbom.cdx.json` (CycloneDX 1.6 من خمسة أنواع lockfiles)، `vulnerabilities.json` (مطابقات OSV مع KEV)، `kev-report.md` (موعد الـ24 ساعة وقالب التقرير)، `openvex.json`، `MANIFEST.sha256` (بصمات للحفظ الطويل)، و`README.md`. يخرج بـ1 عند وجود مطابقة KEV.
- **`kev-watch --dir`**: يعيد فحص الأدلة المحفوظة مقابل KEV اليوم مع كاش يوم واحد.
- **`vex add`**: يضيف/يحدّث بيان OpenVEX ويعيد بصمة المانيفست.
- **`--offline`**: بلا شبكة مع الحفاظ على SBOM والأرشيف والمانيفست.
- **22/22 اختبار Go ناجح** · `go vet` نظيف · Go 1.22+ والمكتبة المعيارية فقط.
- **النطاق بصدق:** أدلة لا رأي قانوني؛ وOSV/KEV مصادر عامة أفضل جهد فغياب نتيجة ليس نفياً؛ وساعة الـ24 تبدأ عند العلم لا عند التشغيل؛ ومحلل pnpm سطري وليس YAML كاملاً؛ وVEX يسجّل ما تصرّح به دون حكم.

---

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.
