# ELMA — Public Edition (`ELMA — Restricted R&D Core` Subset)

> **Edição pública:** este repositório disponibiliza um subconjunto das funcionalidades da ELMA. O núcleo completo é proprietário, de acesso restrito e não integra esta distribuição.
>
> **Public Edition:** This repository provides a reduced public subset of ELMA's capabilities (`ELMA — Public Edition`). The full upstream core (**`ELMA — Restricted R&D Core` / `RRC`** — an internal R&D designation, not an external certification) is proprietary, access-restricted, and excluded from this release (including proprietary Darknet/CTI threat intelligence, Web3/Crypto AML forensics, and automated executive reporting orchestrators). See [`ATTENTION-SECURITY.md`](./ATTENTION-SECURITY.md) for full scope and implemented controls.

---

## Overview

**ELMA — Public Edition** is a modular, tool-augmented Python orchestration framework built on **LangGraph** and local LLMs (**Ollama**). It combines **61 `@tool` modules** across **4 operational profiles** plus a **headless CI/CD pipeline mode (`--modo-pipeline`)**:

1. **Profile `[1]` — Academic & Network Engineering (`ferramentas_academico`)**
   * Host-based and multi-AS VLSM subnet planners (`calcular_vlsm_por_hosts`, `calcular_topologia_vlsm`)
   * Cisco IOS configuration generators (`gerar_config_cisco_bgp`, `gerar_config_cisco_ospf`, `gerar_config_cisco_eigrp`, `gerar_config_dhcp_telnet`, `gerar_config_vlan_multilayer`)
   * BGP neighbor reciprocity and prefix-overlap auditors (`validar_reciprocidade_bgp`, `validar_topologia_bgp`)
   * Local document RAG indexing over PDF/DOCX/TXT (`motor_rag_conhecimento_local`)

2. **Profile `[2]` — DevSecOps, ASPM, Cloud Security & DFIR (`ferramentas_trampo`)**
   * **ASPM & Remediation:** Static secret scanning (`varredura_aspm_segredos`), non-mutating code/IaC hardening clones (`analisar_e_remediar_clone`, `auto_remediar_iac_iam`), and Terraform linting (`terraform_validator`).
   * **Cloud & Containers:** AWS Well-Architected & IAM policy checks (`audit_aws_infrastructure`, `auditar_cloud_iam_aws`), EKS cluster security audit (`auditoria_avancada_aws_eks`), CloudWatch Logs Insights aggregation (`cloudwatch_logs_aggregation`), Kubernetes YAML generation (`kubernetes_manifest_generator`, `kubectl_apply_manifest`), Docker lifecycle (`docker_orchestrator`), and container runtime DFIR (`dfir_container_forensics`).
   * **Observability & CI/CD:** Prometheus scraping, Grafana health/datasource checks (`prometheus_grafana_metrics`), GitHub Actions workflow control (`github_actions_webhook`), and structured JSON SIEM event logging (`log_security_event`).
   * **Hyper-V Lab Automation:** Virtual switch management, blueprint component classification, VM provisioning, and PowerShell Direct OS/AD configuration (`orquestrador_adaptativo_hyperv`, `configurador_os_hyperv`, `classificar_blueprint_componentes`).

3. **Profile `[3]` — Cyber-Physical Edge Telemetry & Post-Quantum Lab (`ferramentas_keter`)**
   * 4-qubit Variational Quantum Circuit host/sensor telemetry mapping (`gerar_laudo_percepcao_realidade`)
   * Learning With Errors (LWE) lattice encryption prototype (`blindagem_pos_quantica`)
   * Triaxial serial/LoRa edge event vector analysis (`processar_vetor_eventos_borda`, `ler_sensor_mpu6050`, `escutar_interface_serial_lora`)
   * Spiking Neural Network (`snnTorch`) simulation (`processar_spike_akida`) and EEG stream interface (`ler_sensor_neural_eeg`)

4. **Profile `[4]` — General Assistant (`ferramentas_sociais`)**
   * Web search (`oraculo_da_rede`), local document RAG (`motor_rag_conhecimento_local`), and screen OCR (`scanner_multimodal_tela`).

---

## Quick Start

### 1. Prerequisites
* **Python 3.10+**
* **[Ollama](https://ollama.com/)** running locally with a tool-capable model (default: `qwen2.5:7b`):
  ```bash
  ollama pull qwen2.5:7b
  ```

### 2. Installation
```bash
git clone https://github.com/<your-username>/elma-public-edition.git
cd elma-public-edition
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Environment Configuration
```bash
cp .env.example .env
# Edit .env with your local directories and optional API tokens.
# Never commit .env to version control.
```

### 4. Running ELMA

**Interactive Mode:**
```bash
python elma_treino.py
```

**Headless CI/CD Audit Mode:**
```bash
python elma_treino.py --modo-pipeline --alvo ./infra/main.tf --tarefa auditoria_simples
```
Exits with code `1` when critical findings or vulnerabilities are reported, and `0` otherwise.

---

## Security Notice
Review [`ATTENTION-SECURITY.md`](./ATTENTION-SECURITY.md) before running administrative, network, or active diagnostic modules. All tools must be executed strictly in authorized environments.
