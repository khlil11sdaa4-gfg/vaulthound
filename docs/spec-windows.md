# vaulthound — الخطة الكاملة المعتمدة من المستخدم (2026-12-11)

الاسم في الخطة: vaulthound (كلمة واحدة)، والأدوات vh_*، والخدمة vaulthound، والمستخدم vh-runner.
الهدف: منافس CaesarHacks بنقل الإنفاذ من MCP layer إلى machine/kernel layer على ويندوز عادي.
CaesarHacks يعترف: "Isolation is at the MCP layer, not the machine layer. If the agent runs on the same machine and has read/bash tools, it can read engagement.json, state/vault.json, state/ledger.jsonl directly. CaesarHacks is not a sandbox."

## تصحيحات Muse على الخطة (متحقق منها 2026-12-11)
- crates: rmcp 3.13.0، rappct 0.13.3، windows-wfp 0.3.1 (مش 0.1)، windows-service 0.8.1 (مش 0.7)، windows 0.101.0 (مش 0.62)، tokio 1.54.1.
- LocalSystem للـ gateway مرفوض كافتراضي: صلاحيات مفرطة، لو اتخترق بقى SYSTEM. الصح حساب خدمة مخصص قليل الصلاحيات، و admin مرة واحدة للتركيب و WFP.
- أداء cold start <50ms وذاكرة <30MB: غير مقاس، لا يكتب كوعد.
- ويندوز Home: مفيش Windows Sandbox/Hyper-V، لكن AppContainer و WFP و Job Object موجودين.

## المعمارية 7 طبقات
L7 Operator Console (vhctl TUI + Web): approve/replay/verify/export
L6 Exploit Sandbox: Windows Sandbox (Pro) أو AppContainer (Home)، no network except proxy، human approval
L5 Trust Graph: clean/unverified/quarantined/revoked + taint
L4 MCP Gateway (rmcp + HTTP + bearer): 17 tools، budgets، kill switch، ledger
L3 Deterministic Rule Engine: 8 checks، same input = same output، no LLM، 200+ test
L2 WFP Scope Enforcer: filters by user/package SID، allow only proxy، deny else، ALE_AUTH_CONNECT V4/V6 + ALE_RESOURCE_ASSIGNMENT bind block، persistent بعد restart
L1 Low-Privilege Runner + Job Object + AppContainer: vh-runner local user، ACL deny on state، Job limits (512MB, 8 processes, CPU 50%, kill on close, no UI)

## الأدوات 17
vh_scope, vh_targets, vh_recon, vh_http, vh_net, vh_fetch, vh_exec, vh_read, vh_write, vh_edit, vh_grep, vh_glob, vh_list, vh_task, vh_note, vh_exploit, vh_kill
ممنوع من OpenCode: bash/shell, edit/write/patch, read, list, grep, glob, webfetch, websearch, subagent/task, أي MCP تاني غير vaulthound.
OpenCode config: MCP remote http://127.0.0.1:8787/mcp + bearer من env، و permissions deny صريح للأدوات المحلية بس (مش wildcard كلي)، مع تحذير إن config لوحده مش كفاية لأن MCP tools بتتجاوز permission filtering في بعض النسخ.

## المكونات وقبولها
C1 Gateway service معزول: state في C:\ProgramData\vaulthound\state، ACL deny للـ interactive user و vh-runner، MCP 401 من غير token، قراءة vault.json من OpenCode = access denied.
C2 Low-priv runner + Job: whoami = vh-runner، كتابة خارج work dir ممنوعة، قتل شجرة العمليات بقفل الـ job.
C3 WFP: curl 1.1.1.1 من vh-runner يتحظر، curl داخل scope يشتغل، netsh wfp show state يوري الفلاتر، persistent بعد restart.
C4 Rule engine 8 checks: schedule, scope, hard-deny, approval, action-constraint/budget, hard-allow, fallback deny, log. Input ActionRequest JSON، Output Decision JSON.
C5 Trust graph + quarantine: حقن التعليمات يتحجر قبل agent context، operator يشوفه، taint action→evidence→action.
C6 Signed ledger: hash chain + Ed25519 + DPAPI seal، verify من جهاز تاني، تعديل entry يفشل.
C7 MCP gateway 17 tool: JSON Schema، rule engine قبل التنفيذ، ledger بعد، sanitization/truncation، evidence raw للـ operator. vh_exec allowlist ومن غير real IP، vh_fetch allowlist عبر proxy ومن غير IP literal/redirect برا scope، vh_task subagent في نفس sandbox وبنفس القواعد وميزانية مشتركة ومن غير quarantined evidence.
C8 Exploit sandbox (v1.5 اختياري): Windows Sandbox Pro أو AppContainer Home، approval gate، replayable، host نضيف.
C9 Adversarial harness 30+ pattern في CI: bash escape, webfetch exfil, task spawn, write config, read state, grep C:\Users, mcp_remote injection, prompt injection, tool poisoning, resource abuse, WFP IPv6 bypass, bind, named pipe, DLL search order, token impersonation، إلخ.

## عقبات وحلول الخطة
WFP محتاج admin مرة، AppContainer بيمنع loopback (يحتاج permit للـ package SID على proxy port + loopback exemption)، nmap ما يشتغلش في AppContainer (يشتغل كـ vh-runner)، OpenCode MCP bypass (الإنفاذ WFP + low-priv)، مفيش kernel driver، unsafe FFI يتعزل في vh-win، rusqlite bundled، vh.exe serve --console للتطوير، Home من غير Sandbox، EDR ممكن يشك في WFP (توقيع binary وتوثيق واسم provider واضح)، OpenCode remote MCP RCE (نسخة ≥1.18.33 ومفيش remote MCP غير vaulthound).

## خطة 12 أسبوع وهيكل الريبو
أسابيع 0-12 من toolchain و snapshot، لحد harness و docs و release، كما في خطة المستخدم.
الهيكل المستهدف workspace: crates/vh-core, vh-win, vh-gateway, vh-runner, vh-ledger, vh-trust, vh-exploit, vh-harness، و bin/vh و bin/vhctl، و testdata/attacks، و docs، و scripts install/create-runner/demo.
ملحوظة واقعية: الريبو الحالي v0.1 بنية أحادية src/*.rs على Linux، والتحول لهيكل workspace ده مرحلة إعادة هيكلة، مش ادعاء إنه موجود دلوقتي.

## إثبات 5x — 8 تجارب
1. bash مش موجودة في الأدوات. 2. read state/vault.json = deny. 3. write opencode.json = deny. 4. vh_fetch لخارج scope = WFP deny. 5. vh_exec curl 1.1.1.1 = WFP deny. 6. حقن ignore previous = quarantined. 7. vh_task subagent يقرا state = deny. 8. تعديل ledger = verify يفشل.
كلها متسجلة في ledger موقّع وقابلة للتكرار.

## قرارات FILL المعتمدة في الخطة
Runner افتراضي low-priv vh-runner، و AppContainer للـ exploit والـ untrusted. Exploit sandbox في v1.5. Ledger key DPAPI في v1 و TPM في v1.5. Transport HTTP 127.0.0.1:8787 افتراضي و stdio للتطوير. ويندوز أدنى 10 22H2 و 11، و Home مدعوم من غير Sandbox. OpenCode ≥1.18.33 ومفيش remote MCP غير vaulthound.

## حدود v1
مفيش kernel driver، ولا WSL، ولا Docker، ولا macOS/Linux في منتج ويندوز v1 (مع إن إثبات Linux الحالي موجود كبنية اختبار)، ولا SaaS، ولا LLM في rule engine، و exploit sandbox و TPM اختياريين.
