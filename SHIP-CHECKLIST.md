# Manual checklist — the parts Claude Code cannot do for you

Grouped by when they block you. Items marked **[gate]** must happen before the
milestone they precede.

---

## Before M0

- [ ] **[gate]** Install: Node 22 LTS (`nvm install 22`), Docker Desktop, `k6`,
      `gitleaks`. Verify `docker run hello-world` works — Docker on WSL2/Windows is
      the most common day-one time sink.
- [ ] **[gate]** Create the GitHub repo. Public — this is a portfolio piece.
- [ ] Enable in repo settings: **secret scanning + push protection**, Dependabot
      alerts, branch protection on `main` (require CI to pass). Push protection has
      saved more portfolio repos than any linter.
- [ ] Add `LICENSE` (MIT) and `SECURITY.md`.
- [ ] Generate your own tokens: `openssl rand -hex 32`. Hash them, put the *hashes*
      in `.env`, keep plaintext in a password manager. Never in the repo, never in a
      commit message, never pasted into a chat.
- [ ] Install **MCP Inspector** (`npx @modelcontextprotocol/inspector`) — this is how
      you sanity-check the server as a human, not through tests.

## Ongoing (you, not the agent)

- [ ] **Delete-the-control drill.** After every security control lands: comment it
      out, run its adversarial test, confirm red, restore. If it stays green, tell
      Claude Code the test is fake and make it write a real one. Do this every single
      time. It is the difference between a hardened server and a server with a
      `security/` folder.
- [ ] Read every diff touching `src/security/` and `src/tools/lib/` line by line.
      You will be asked about this code in an interview by someone who did not write
      it either — but they will assume *you* did.
- [ ] Keep a `docs/DECISIONS.md` or interview notebook: for each control, one
      paragraph in your own words on the threat, the mitigation, and the test. Write
      it after each milestone while it is fresh, not the night before an interview.
- [ ] Commit under your own name with real, incremental history. A repo with one
      commit titled "initial commit" containing 4,000 lines reads as generated.

## Before M5 (load test) — **this is where credibility is won or lost**

- [ ] **[gate]** Decide and document the test topology. Best: server in Docker with
      explicit `cpus`/`mem_limit`, harness on the host or a second machine. Acceptable:
      single host — but you must say so in `docs/LOAD-TEST.md`. Undocumented topology
      makes every number unfalsifiable, and an interviewer will notice.
- [ ] Record the hardware: CPU model, core count, RAM, OS. One line in the doc.
- [ ] Run each scenario at least 3 times. Report the median run, note variance. A
      single run is an anecdote.
- [ ] Commit the raw k6 JSON summaries. Screenshots are nice; raw artifacts are proof.
- [ ] Watch the run live (`docker stats`) and note where the bottleneck sat — CPU,
      event loop, or the harness itself. If the harness was the bottleneck, your
      number measures k6, not your server. Say so and fix it.

## Security validation you run yourself

- [ ] `npm audit --production` and `npx osv-scanner .` — resolve or document.
- [ ] `trivy image <your-image>` — a container with critical CVEs undercuts the whole
      pitch.
- [ ] `gitleaks detect --no-git` over the working tree and `gitleaks detect` over
      history before making the repo public.
- [ ] `semgrep --config auto` — triage findings, note false positives in the README.
- [ ] Confirm the container runs as **non-root** (`docker exec … whoami`).
- [ ] Manually try three attacks yourself, outside the test suite, and record what
      happened: hit the endpoint with no token; call `url_metadata` on
      `http://169.254.169.254/latest/meta-data/`; feed `regex_test` the classic
      `(a+)+$` against a long non-matching string. Seeing your own defenses fire is
      what makes you sound calm describing them.

## Shipping / presentation

- [ ] `README.md` written **by you**, not generated: architecture diagram, the 12
      tools table, the threat→control→test table, real load numbers with caveats,
      and an honest "known limitations / not implemented" section. That section is
      the most persuasive thing in the repo.
- [ ] Record a 60–120s demo: MCP Inspector or Claude Desktop connecting, a valid
      call, a schema rejection, a 429 firing. GIF or unlisted video, linked in README.
- [ ] Optional but strong: deploy to Fly.io / Railway / Render with real TLS, and add
      a `docs/DEPLOY.md`. A live URL an interviewer can `curl` is disproportionately
      convincing.
- [ ] Ask one person (classmate, TA, anyone) to spend 30 minutes trying to break it.
      Credit them in the README. Fix or document what they find.

## Resume + interview

- [ ] **[gate]** After M5, audit the bullet phrase by phrase against the repo. Only
      keep what an artifact proves. Candidate final wording, adjust to reality:

  > Built and hardened a Model Context Protocol server (TypeScript, official SDK)
  > exposing 12 scope-authenticated tools; enforced strict Zod input/output schemas,
  > two-layer per-principal rate limiting, and SSRF/ReDoS/sandbox/tenant-isolation
  > defenses, each backed by an adversarial test; load-tested to N concurrent agent
  > clients at p95 X ms / Y RPS.

  Replace N/X/Y with measured values. If the breaking point is well above 50, cite
  the higher number and mention 50 as the sustained-load figure.

- [ ] Rehearse the three questions you will actually get:
      1. "Why is rate limiting in two places?"
      2. "Node has a `vm` module — why didn't you use it for `math_eval`?"
      3. "Your SSRF check allow-lists hostnames. How do I beat it?"
      If any answer is shaky, the control is not yours yet. Go reread the code.
- [ ] Prepare one honest failure story: something you built, tested, discovered was
      bypassable, and fixed. Interviewers weight that above any metric.
