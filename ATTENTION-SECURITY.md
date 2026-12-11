# ATTENTION-SECURITY — Scope, Access Governance & Implemented Controls

## 1. Distribution Identity (`ELMA — Public Edition` vs. `ELMA — Restricted R&D Core`)

| Portuguese | English |
|---|---|
| **Núcleo proprietário de acesso restrito** | **Restricted Proprietary Core** |
| Núcleo restrito de pesquisa e desenvolvimento | Restricted R&D Core (`RRC`) |
| Tecnologia proprietária de distribuição controlada | Proprietary Technology — Controlled Distribution |

> **Internal Classification Note (`RRC — Restricted R&D Core`):** `RRC` is an **internal research and development designation** used to classify proprietary upstream modules. It is **not** a government security clearance or external regulatory certification.

### What This Repository Contains (`ELMA — Public Edition`)
This repository publishes a **reduced public subset** (`ELMA — Public Edition`) of the ELMA architecture focused on ASPM, DevSecOps, Cloud Security, Network Automation, and Cyber-Physical Edge Telemetry.

The full upstream engine (**`ELMA — Restricted R&D Core`**) is proprietary, maintained under restricted access, and **does not form part of this public distribution**. Specifically, proprietary consulting and R&D modules excluded from this release include:
* Darknet / Deep Web CTI tracking and automated OSINT surface-mapping orchestrators
* Web3 / Crypto AML wallet forensics, DeFi rugpull/honeypot analysis, and Solidity smart-contract auditing pipelines
* Automated multi-threaded PDF executive report generators and SMTP dispatchers
* Private knowledge-base datasets and hardware-bound R&D integrations

---

## 2. Implemented Technical Security Controls (Verifiable in Code)

Rather than relying on unverified claims, the controls actually implemented in `elma_treino.py` are documented below:

1. **Environment-Isolated Credentials (`os.getenv` / optional local `.env`)**
   * No API keys, cloud tokens, or lab passwords are hardcoded in the source file.
   * `python-dotenv` loads `.env` only from the script's own directory with `override=False`, never overwriting explicit process environment variables.
   * Cisco IOS and Hyper-V domain generators fail closed (`ValueError` / explicit error) if required secrets (`ELMA_CISCO_ENABLE_SECRET`, `ELMA_CISCO_TELNET_PASSWORD`, `ELMA_LAB_ADMIN_PASSWORD`) are absent from the environment.

2. **Non-Mutating Remediation (`_secured` / `_seguro` Clones)**
   * Automated AppSec (`analisar_e_remediar_clone`) and IaC/IAM (`auto_remediar_iac_iam`) remediation tools write hardened copies (`*_secured.*` / `*_seguro.*`) rather than overwriting original files unless the explicit in-place patch tool (`aplicar_patch_remediacao`) is invoked.

3. **Destructive Command Guardrails**
   * Host diagnostic execution (`executor_de_sistema`) blocks destructive storage, VM, and process-termination commands (`remove-vmswitch`, `remove-vm`, `clear-disk`, `format-volume`, `remove-item`, `stop-process`) before subprocess invocation.

4. **Strict Input & DNS-1123 Validation**
   * Kubernetes manifest generation (`kubernetes_manifest_generator`) validates `app_name` and `namespace` against strict DNS-1123 regular expressions and bounds `replicas` (`1..100`).
   * Hyper-V virtual switch management (`gerenciador_switches_hyperv`), Prometheus target checks (`prometheus_grafana_metrics`), and GitHub repository selectors (`github_actions_webhook`) enforce allowlist regex validation before execution.
   * TLS certificate verification remains enabled by default across HTTP requests.

5. **Important Operational Caveats**
   * **Templates Require Review:** Generated Kubernetes, Terraform, and Cisco IOS templates are starting baselines; placeholders (such as container images, volume IDs, Secrets, and domain names) must be reviewed and configured before deployment.
   * **Authorized Use Only:** Active diagnostic, DAST fuzzing (`fuzzer_mutacional_web`), packet sniffing (`analise_trafego_local`), SSH (`infiltracao_ssh`), and container DFIR (`dfir_container_forensics`) modules must be executed strictly in authorized lab environments or systems under your explicit administrative control.
