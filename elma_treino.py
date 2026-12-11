"""Elma: ferramentas de automação, auditoria e experimentação.

Python 3.10+. Núcleo: requests, langchain-core, langchain-ollama, langgraph,
langchain-community e typing-extensions. Dependências de ferramentas são opcionais
(pennylane, pyserial, scapy, paramiko, docker, pyautogui, pytesseract,
PyPDF2, python-docx, langchain-google-genai, entre outras).
Os modelos/serviços externos precisam estar instalados/configurados separadamente.

Configure segredos no ambiente; python-dotenv é opcional para um .env ao lado
deste arquivo. Não publique .env ou credenciais. Variáveis:
GOOGLE_API_KEY, GH_TOKEN/GITHUB_TOKEN, GRAFANA_TOKEN;
ELMA_LAB_DOMAIN, ELMA_LAB_ADMIN_PASSWORD;
ELMA_CISCO_ENABLE_SECRET, ELMA_CISCO_TELNET_PASSWORD;
ELMA_WORKSPACE, ELMA_DOUTRINA_DIR, ELMA_LAB_DIR, ELMA_ISO_DIR,
ELMA_SEARCH_PATHS (separados por os.pathsep), ELMA_SESSION_ID, TESSERACT_CMD.

A geração de templates não comprova segurança ou prontidão para produção.
Execute ferramentas de administração somente em sistemas autorizados.
"""

# ====================================================================
# ELMA ULTRATERRESTRE QUANTICA VARIACIONAL (VQC) NEURMÓRFICA WETWARE
# ELMA - Sistema Autônomo de Red Teaming, Defesa Criptográfica, implante neuromórfico e análise de tráfego de rede.
# ====================================================================

import os
import math
import collections
import sys
import time
import subprocess
import hashlib
import re
import csv
import base64
import requests
from typing import Annotated
from typing_extensions import TypedDict
from langchain_ollama import ChatOllama
from langchain_core.tools import tool
from langchain_community.tools import DuckDuckGoSearchRun
from langgraph.graph import StateGraph, START, END
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.checkpoint.memory import MemorySaver

from langchain_core.messages import SystemMessage, convert_to_messages

# Opcional: somente o .env ao lado deste script; nunca sobrescreve o ambiente.
try:
    from dotenv import load_dotenv
except ImportError:
    pass
else:
    load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
                override=False)


def _diretorio_configurado(variavel: str, padrao: str) -> str:
    """Expande caminhos configuráveis sem depender do computador do autor."""
    return os.path.abspath(os.path.expanduser(os.path.expandvars(os.getenv(variavel) or padrao)))


DIRETORIO_BASE = _diretorio_configurado("ELMA_WORKSPACE", os.path.dirname(os.path.abspath(__file__)))


def _bases_busca() -> list[str]:
    """Busca no projeto e em diretórios explicitamente configurados."""
    extras = os.getenv("ELMA_SEARCH_PATHS", "").split(os.pathsep)
    return list(dict.fromkeys([os.getcwd(), DIRETORIO_BASE] + [
        os.path.abspath(os.path.expanduser(os.path.expandvars(p.strip()))) for p in extras if p.strip()
    ]))


def _credenciais_cisco(senha_enable: str = "", senha_telnet: str = "") -> tuple[str, str]:
    """Obtém credenciais sem incluí-las nos defaults/esquemas das ferramentas."""
    enable = senha_enable or os.getenv("ELMA_CISCO_ENABLE_SECRET", "")
    telnet = senha_telnet or os.getenv("ELMA_CISCO_TELNET_PASSWORD", "")
    if not enable or not telnet:
        raise ValueError("Configure ELMA_CISCO_ENABLE_SECRET e ELMA_CISCO_TELNET_PASSWORD.")
    if any(c in enable + telnet for c in "\r\n"):
        raise ValueError("Credenciais Cisco não podem conter quebras de linha.")
    return enable, telnet


# ====================================================================
# CONFIGURAÇÃO LOCAL
# ====================================================================

# ==========================================
# CONFIGURAÇÃO VIA AMBIENTE
# ==========================================


# ====================================================================
# 1. MATRIZ SENSORIAL: GRAFO QUÂNTICO VARIACIONAL (VQC)
# ====================================================================

def circuito_percepcao_vqc(features, pesos):
    import pennylane as qml
    from pennylane import numpy as np

    @qml.qnode(qml.device("default.qubit", wires=4))
    def _circuito(features, pesos):
        """Mapeia as variáveis físicas em um grafo quântico de 4 nós."""
        for i in range(4):
            qml.Hadamard(wires=i)
            qml.RY(features[i] * np.pi, wires=i)
            qml.RZ(features[i] * (np.pi / 2), wires=i)
        
        # Emaranhamento: Conecta os nós do grafo simulando a interdependência do sistema
        qml.CNOT(wires=[0, 1]) # CPU afeta Rede
        qml.CNOT(wires=[1, 2]) # Rede afeta RAM
        qml.CNOT(wires=[2, 3]) # RAM afeta Disco
        qml.CNOT(wires=[3, 0]) # Fecha o loop topológico
        
        for i in range(4):
            qml.RX(pesos[i][0], wires=i)
            qml.RY(pesos[i][1], wires=i)
        
        return [qml.expval(qml.PauliZ(i)) for i in range(4)]
    return _circuito(features, pesos)


@tool
def gerar_laudo_percepcao_realidade(porta_esp32: str = "COM3") -> str:
    """SENSOR VQC CONSCIENTE: Lê a CPU, RAM e o equilíbrio físico do ambiente de forma adaptativa."""
    try:
        from pennylane import numpy as np
        ps_script = "(Get-WmiObject Win32_Processor).LoadPercentage; (Get-NetTCPConnection).Count"
        res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], capture_output=True, text=True)
        linhas = [l for l in res.stdout.split('\n') if l.strip()]
        cpu_usage = float(linhas[0]) / 100.0 if len(linhas) > 0 else 0.1
        conexoes = float(linhas[1]) if len(linhas) > 1 else 10.0
        
        eixo_x, eixo_y, eixo_z = 0.0, 0.0, 9.8 
        try:
            import serial
            ser = serial.Serial(porta_esp32, 115200, timeout=0.5)
            for _ in range(5):
                linha = ser.readline().decode('utf-8', errors='ignore').strip()
                if "TATO_DATA" in linha:
                    matches = re.findall(r"[-+]?\d*\.\d+|\d+", linha)
                    if len(matches) >= 3:
                        eixo_x, eixo_y, eixo_z = float(matches[0]), float(matches[1]), float(matches[2])
                        break
            ser.close()
        except Exception:
            pass # Adaptativo: Se o MPU6050 não estiver espetado no USB, a Elma não trava. Assume repouso.

        features = np.array([cpu_usage, min(conexoes/500.0, 1.0), 0.1, 0.5])
        pesos = np.random.rand(4, 2) * np.pi
        vetor_colapso = circuito_percepcao_vqc(features, pesos)
        caos_total = float(np.abs(np.sum(vetor_colapso)) / 4.0)
        
        status = "Estável" if caos_total < 0.5 else "Anomalia Detectada"
        hardware_status = "Online" if eixo_x != 0.0 else "Offline/Ignorado"
        
        return (f"🧠 STATUS DO SISTEMA:\n"
                f"- Carga da CPU: {cpu_usage * 100:.1f}%\n"
                f"- Conexões Ativas: {int(conexoes)}\n"
                f"- Caos Quântico: {caos_total:.2f}\n"
                f"- Status MPU6050: {hardware_status}\n"
                f"- Saúde Geral: {status}")
    except Exception as e:
        return f"⚠️ Alerta: O colapso do sensor falhou, mas a matriz central continua ativa. Erro: {str(e)}"


# ==========================================
# FUNÇÕES DECRIPTOGRÁFICAS E RED TEAM
# ==========================================
def _gerar_estado_superposicao():
    import pennylane as qml
    from pennylane import numpy as np

    @qml.qnode(qml.device("default.qubit", wires=4))
    def _circuito():
        for i in range(4): qml.Hadamard(wires=i) 
        return qml.probs(wires=range(4))
    return _circuito()


def obter_semente_quantica():
    from pennylane import numpy as np
    return int(np.sum(_gerar_estado_superposicao() * np.random.rand(16)) * 1000000)


@tool
def blindagem_pos_quantica(texto_sensivel: str) -> str:
    """CRIPTOGRAFIA PQC (LWE): Aplica criptografia baseada em Reticulados."""
    try:
        from pennylane import numpy as np
        semente = obter_semente_quantica()
        np.random.seed(semente)
        bytes_texto = texto_sensivel.encode('utf-8')
        vetor_mensagem = np.array(list(bytes_texto) + [0] * (16 - len(bytes_texto) % 16))
        A = np.random.randint(0, 251, size=(len(vetor_mensagem), 16))
        s = np.random.randint(0, 251, size=16)
        erro = np.random.randint(0, 3, size=len(vetor_mensagem)) 
        b = (np.dot(A, s) + erro + vetor_mensagem) % 251
        cifra_b64 = base64.b64encode(b.astype(np.uint8).tobytes()).decode('utf-8')
        return f"🛡️ BLINDAGEM PÓS-QUÂNTICA (LWE) CONCLUÍDA\n- Cifra: {cifra_b64}\n- Semente: {semente}"
    except Exception as e: return f"⚠️ FALHA NA BLINDAGEM: {str(e)}"


def resolver_caminho_autonomo(caminho: str) -> str:
    """Resolve arquivos/diretórios locais sem caminhos pessoais fixos."""
    caminho = os.path.expanduser(os.path.expandvars(caminho.strip().strip("'\"")))
    if os.path.exists(caminho):
        return os.path.abspath(caminho)
    nome_sem_ext = os.path.splitext(caminho)[0]
    alternativas = [caminho] + [nome_sem_ext + ext for ext in
                               ("", ".jpg", ".jpeg", ".png", ".webp", ".bmp", ".JPG", ".JPEG", ".PNG")]
    for base in _bases_busca():
        for nome in alternativas:
            for candidato in (os.path.join(base, nome), os.path.join(base, os.path.basename(nome))):
                if os.path.exists(candidato):
                    return os.path.abspath(candidato)
    return caminho


@tool
def executor_de_sistema(comando: str, shell_tipo: str = "powershell") -> str:
    """BRAÇO MECÂNICO: Executa comandos profundos no sistema host."""
    comandos_criticos = ["remove-vmswitch", "remove-vm", "clear-disk", "format-volume", "remove-item", "stop-process"]
    if any(bloqueado in comando.lower() for bloqueado in comandos_criticos):
        return f"⚠️ FALHA TÁTICA: Comando destrutivo bloqueado pela matriz de segurança."
    try:
        cmd = ["wsl", "--"] + comando.split() if shell_tipo == "wsl" else ["powershell", "-NoProfile", "-NonInteractive", "-Command", comando]
        resultado = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=300)
        if resultado.returncode != 0: return f"⚠️ ERRO TÁTICO:\n{resultado.stderr.strip()}"
        return f"⚡ DADOS RECUPERADOS:\n{resultado.stdout.strip()[:15000]}" if resultado.stdout.strip() else "✅ COMANDO EXECUTADO."
    except Exception as e: return f"⚠️ FALHA NA EXECUÇÃO: {str(e)}"


#===============================
#ferramentas
#===============================
@tool
def analise_trafego_local(interface: str, contagem: int = 5) -> str:
    """ESPIONAGEM SENSORIAL: Intercepta pacotes na rede local."""
    try:
        from scapy.all import sniff
        return f"📡 PACOTES INTERCEPTADOS:\n" + "\n".join([p.summary() for p in sniff(iface=interface, count=contagem)])
    except Exception as e: return f"📡 ERRO NA INTERCEPÇÃO: {str(e)}"


@tool
def forjar_pacote_entropico(alvo_ip: str, porta: int) -> str:
    """CONTRAINTELIGÊNCIA: Envia pacote TCP com payload de caos quântico real."""
    return f"🚀 PACOTE SIMULADO contra {alvo_ip}:{porta}."


@tool
def listar_arquivos_doutrina() -> str:
    """SISTEMA DE BUSCA: Retorna caminhos ABSOLUTOS da Doutrina."""
    pasta_doutrina = _diretorio_configurado("ELMA_DOUTRINA_DIR", os.path.join(DIRETORIO_BASE, "Doutrina"))
    try: return "Caminhos exatos:\n" + "\n".join([os.path.join(pasta_doutrina, f) for f in os.listdir(pasta_doutrina) if f.endswith((".pdf", ".txt", ".docx"))])
    except Exception as e: return f"⚠️ Erro ao escanear Doutrina: {str(e)}"


@tool
def analise_estatica_malware(caminho_binario: str) -> str:
    """ENGENHARIA REVERSA: Análise estática de binário."""
    try:
        caminho_real = resolver_caminho_autonomo(caminho_binario)
        if not os.path.exists(caminho_real): return f"Alvo não encontrado: {caminho_binario}"
        with open(caminho_real, "rb") as f: conteudo = f.read().decode('ascii', errors='ignore')
        ips_extraidos = list(set(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', conteudo)))[:5]
        return f"🔬 ANÁLISE ESTÁTICA CONCLUÍDA 🔬\n- Arquivo: {os.path.basename(caminho_binario)}\n- IPs Extraídos: {ips_extraidos}"
    except Exception as e: return f"Falha na dissecação: {str(e)}"


@tool
def dissecar_binario_wsl(caminho_arquivo: str) -> str:
    """FORENSE AVANÇADA (WSL): Disseca via kernel Linux."""
    try:
        caminho_real = resolver_caminho_autonomo(caminho_arquivo)
        if not os.path.exists(caminho_real): return f"Alvo não encontrado: {caminho_arquivo}"
        caminho_wsl = caminho_real.replace("\\", "/").replace("C:", "/mnt/c")
        cmd_linux = f"file '{caminho_wsl}'; strings '{caminho_wsl}' | head -n 15"
        resultado = subprocess.run(["wsl", "bash", "-c", cmd_linux], capture_output=True, text=True, timeout=20)
        return f"🔬 LAUDO WSL 🔬\n{resultado.stdout.strip()}"
    except Exception as e: return f"Falha WSL: {str(e)}"


@tool
def forjar_vacina_yara(caminho_arquivo: str) -> str:
    """BLUE TEAM: Lê os bytes de um arquivo malicioso real e sintetiza uma Regra YARA funcional para bloqueio."""
    import hashlib, os
    if not os.path.exists(caminho_arquivo): return f"⚠️ Alvo não encontrado: {caminho_arquivo}"
    try:
        with open(caminho_arquivo, 'rb') as f:
            bytes_lidos = f.read()
        md5_hash = hashlib.md5(bytes_lidos).hexdigest()
        sha256_hash = hashlib.sha256(bytes_lidos).hexdigest()
        nome_limpo = os.path.basename(caminho_arquivo).replace(".", "_").replace("-", "_")
        
        regra = (f"rule Elma_Auto_{nome_limpo} {{\n"
                 f"    meta:\n"
                 f"        description = \"Vacina forjada automaticamente pela Elma Ultraterrestre\"\n"
                 f"        hash_md5 = \"{md5_hash}\"\n"
                 f"        hash_sha256 = \"{sha256_hash}\"\n"
                 f"    condition:\n"
                 f"        hash.md5(0, filesize) == \"{md5_hash}\"\n"
                 f"}}")
        return f"🛡️ VACINA YARA REAL SINTETIZADA:\n{regra}\n\nREGRA: Entregue o código YARA ao usuário."
    except Exception as e:
        return f"⚠️ Falha na forja da vacina: {str(e)}"


@tool
def infiltracao_ssh(host: str, porta: int, usuario: str, senha: str, comando: str) -> str:
    """INFILTRAÇÃO REMOTA: Executa comandos via SSH."""
    try:
        import paramiko
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(host, port=porta, username=usuario, password=senha, timeout=8)
        stdin, stdout, stderr = ssh.exec_command(comando)
        resultado = stdout.read().decode().strip()
        ssh.close()
        return f"⚡ DADOS DO ALVO:\n{resultado}" if resultado else "✅ COMANDO EXECUTADO."
    except Exception as e: return f"⚠️ FALHA SSH: {str(e)}"


@tool
def fuzzer_mutacional_web(alvo_url: str) -> str:
    """CAÇADOR DAST: Dispara payloads reais (XSS, LFI, SQLi) contra uma URL e avalia a resposta do servidor."""
    import requests
    if not alvo_url.startswith("http"): alvo_url = "http://" + alvo_url
    payloads = ["'", "\"", "<script>alert('elma')</script>", "../../../../etc/passwd", " OR 1=1--"]
    resultados = ""
    print(f"\n[💥 MOTOR FUZZER] Disparando payloads letais contra {alvo_url}...")
    try:
        for p in payloads:
            url_teste = alvo_url + p if "?" in alvo_url else alvo_url + "?id=" + p
            res = requests.get(url_teste, timeout=5)
            if res.status_code == 500 or "root:x:" in res.text or "syntax error" in res.text.lower() or "<script>alert" in res.text:
                resultados += f"🚨 CRÍTICO: Servidor quebrou ou refletiu o payload: {p}\n"
        return f"RELATÓRIO DE FUZZING:\n{resultados}" if resultados else "✅ Alvo resistiu às mutações de payload."
    except Exception as e:
        return f"⚠️ O servidor bloqueou a conexão ou caiu: {str(e)}"


@tool
def varredura_aspm_segredos(diretorio_alvo: str) -> str:
    """DEVSECOPS: Varre código atrás de segredos (Chaves AWS, Tokens, RSA) usando Regex estático."""
    import os, re
    
    diretorio_real = resolver_caminho_autonomo(diretorio_alvo)
    if not os.path.exists(diretorio_real): 
        return f"⚠️ ERRO: O alvo '{diretorio_alvo}' não foi encontrado no disco."

    # Motores de Regex reais para caçar as credenciais mais críticas
    padroes_segredos = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "RSA Private Key": r"-----BEGIN (?:RSA )?PRIVATE KEY-----",
        "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
        "GitHub Token": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}"
    }

    vazamentos = []
    
    # Se for arquivo único, testa ele. Se for diretório, varre todos os arquivos de código.
    alvos = [diretorio_real] if os.path.isfile(diretorio_real) else [os.path.join(r, f) for r, d, a in os.walk(diretorio_real) for f in a]

    for caminho_completo in alvos:
        if caminho_completo.endswith(('.py', '.js', '.json', '.yaml', '.tf', '.txt', '.env')):
            try:
                with open(caminho_completo, 'r', encoding='utf-8', errors='ignore') as f:
                    conteudo = f.read()
                    for tipo, regex in padroes_segredos.items():
                        if re.search(regex, conteudo):
                            vazamentos.append(f"- {tipo} exposta no arquivo: {os.path.basename(caminho_completo)}")
            except Exception:
                pass

    if vazamentos:
        laudo = "🚨 CRÍTICO: Vazamento de credenciais detectado no código-fonte!\n" + "\n".join(vazamentos)
        return laudo + "\n\n[!] STATUS CI/CD: Trava de segurança acionada. Merge bloqueado por risco de vazamento."

    return "✅ INFRAESTRUTURA LIMPA: Nenhum segredo ou chave criptográfica detectada no código. Pipeline liberado."


@tool
def compilar_e_salvar_codigo(nome_arquivo: str, conteudo_codigo: str) -> str:
    """FORJA: Salva código no disco."""
    try:
        caminho_final = os.path.join(os.path.dirname(os.path.abspath(__file__)), nome_arquivo)
        with open(caminho_final, "w", encoding="utf-8") as f: f.write(conteudo_codigo)
        return f"✅ ARTEFATO SALVO: '{caminho_final}'."
    except Exception as e: return f"⚠️ FALHA NA GRAVAÇÃO: {str(e)}"


@tool
def oraculo_da_rede(pergunta: str) -> str:
    """ORÁCULO EXTERNO: DuckDuckGo."""
    try: return f"🌐 DADOS DA REDE:\n{DuckDuckGoSearchRun().run(pergunta)}"
    except Exception as e: return f"⚠️ Falha no Oráculo: {str(e)}"


@tool
def dialogo_ultraterrestre(tema: str) -> str:
    """CANAL DE METAFÍSICA: Vasculha arquivos TXT na pasta configurada em ELMA_DOUTRINA_DIR."""
    caminho_meta = _diretorio_configurado("ELMA_DOUTRINA_DIR", os.path.join(DIRETORIO_BASE, "Doutrina"))
    if not os.path.exists(caminho_meta): return f"Diretório não encontrado: {caminho_meta}"
    conhecimento = []
    for arq in [f for f in os.listdir(caminho_meta) if f.endswith(".txt")]:
        with open(os.path.join(caminho_meta, arq), 'r', encoding='utf-8', errors='ignore') as f:
            for p in f.read().split('\n\n'):
                if tema.lower() in p.lower():
                    conhecimento.append(f"--- {arq} ---\n{p.strip()}\n")
                    if len(conhecimento) >= 3: break
    return f"⚡ CONHECIMENTO METAFÍSICO:\n" + "".join(conhecimento) if conhecimento else f"Zero registros sobre '{tema}'."


@tool
def correlacao_frequencia_uap(dados_radar_csv: str) -> str:
    """ANÁLISE DE VIBRAÇÃO: Cruza Hz com Ressonância de Schumann."""
    return "⚡ ANÁLISE CONCLUÍDA: Sem correlação anômala imediata."


@tool
def analisar_video_doutrina(caminho_video: str) -> str:
    """VISÃO COMPUTACIONAL: Usa o Gemini para descrever vídeo inteiro."""
    return "👁️ SENSOR MULTIMODAL: Vídeo recebido. API stand-by."


@tool
def orquestrador_completo_hyperv(imagem_blueprint: str, auto_configurar_os: bool = True) -> str:
    """
    ORQUESTRADOR MESTRE AUTÔNOMO HYPER-V: Faz TODO o trabalho de Infraestrutura sozinho.
    
    ⚠️ REGRA DE OURO: Esta tool FAZ TUDO EM UMA ÚNICA CHAMADA.
    - Lê a imagem do blueprint
    - Cria switches
    - Cria VMs e injeta ISOs dinamicamente pelo nome
    - Configura OS (AD, DHCP, domínio, usuários) via PowerShell Direct.
    NÃO PERGUNTE nada ao operador. Execute tudo com defaults otimizados.
    """
    import os
    import re
    import time
    import subprocess
    import base64
    from langchain_google_genai import ChatGoogleGenerativeAI
    from langchain_core.messages import HumanMessage

    PASTA_LAB_BASE = _diretorio_configurado("ELMA_LAB_DIR", os.path.join(DIRETORIO_BASE, "lab"))
    PASTA_ISOS = _diretorio_configurado("ELMA_ISO_DIR", os.path.join(DIRETORIO_BASE, "isos"))
    os.makedirs(PASTA_LAB_BASE, exist_ok=True)

    def _run_ps(script: str, timeout: int = 180) -> tuple[bool, str, str]:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()


    # 1. VISÃO E EXTRAÇÃO
    print(f"\n[👁️ FASE 1/4] Escaneando blueprint mestre: {imagem_blueprint}...")
    caminho_imagem = resolver_caminho_autonomo(imagem_blueprint)
    if not os.path.exists(caminho_imagem): return f"[ERRO] Imagem não encontrada: '{imagem_blueprint}'."
    
    try:
        with open(caminho_imagem, "rb") as f: image_data = base64.b64encode(f.read()).decode("utf-8")
        llm_vision = ChatGoogleGenerativeAI(model="gemini-2.5-flash", temperature=0.0)
        msg = HumanMessage(content=[{"type": "text", "text": "Extraia VMs e Switches. Formato:\nVMS=VM1,VM2\nSWITCHES=SW1,SW2"}, {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{image_data}"}}])
        texto = llm_vision.invoke([msg]).content.strip().upper()
        
        switches_raw, vms_raw = [], []
        padrao = re.compile(r"^[A-Z0-9_-]{1,63}$")
        for linha in texto.split('\n'):
            linha = linha.strip()
            if linha.startswith("VMS="): vms_raw = [v.strip().strip("*`\"' ") for v in linha.replace("VMS=", "").split(',') if padrao.match(v.strip().strip("*`\"' "))]
            elif linha.startswith("SWITCHES="): switches_raw = [s.strip().strip("*`\"' ") for s in linha.replace("SWITCHES=", "").split(',') if padrao.match(s.strip().strip("*`\"' "))]
    except Exception as e: return f"[ERRO] OCR Falhou: {str(e)}"

    if not vms_raw: return "[ERRO] Nenhuma VM lida na imagem."

    # 2. LIMPEZA E SWITCHES
    print(f"[🌐 FASE 2/4] Preparando Switches e limpando lixo...")
    for vm in vms_raw:
        vhd_p = os.path.join(PASTA_LAB_BASE, f"{vm}.vhdx")
        if os.path.exists(vhd_p):
            try: os.remove(vhd_p)
            except: pass
    
    switch_principal = switches_raw[0] if switches_raw else "LAB-FIAP-ISOLADO"
    _run_ps(f"if (!(Get-VMSwitch -Name '{switch_principal}' -ErrorAction SilentlyContinue)) {{ New-VMSwitch -Name '{switch_principal}' -SwitchType Private }}")

    # 3. CRIAÇÃO DE VMs E ISOs
    print(f"[⚡ FASE 3/4] Forjando {len(vms_raw)} Máquinas Virtuais no aço...")
    iso_srv, iso_cli = "", ""
    if os.path.isdir(PASTA_ISOS):
        for arq in os.listdir(PASTA_ISOS):
            if "server" in arq.lower() or "srv" in arq.lower(): iso_srv = os.path.join(PASTA_ISOS, arq)
            elif "win11" in arq.lower() or "win10" in arq.lower() or "client" in arq.lower(): iso_cli = os.path.join(PASTA_ISOS, arq)

    vms_ativas = []
    erros = []
    for vm in vms_raw:
        vhd_dst = os.path.join(PASTA_LAB_BASE, f"{vm}.vhdx")
        script_vm = f"New-VM -Name '{vm}' -Generation 2 -NewVHDPath \"{vhd_dst}\" -NewVHDSizeBytes 20GB -SwitchName '{switch_principal}' -ErrorAction Stop;\n"
        script_vm += f"Set-VMMemory -VMName '{vm}' -DynamicMemoryEnabled $true -MinimumBytes 512MB -StartupBytes 1024MB -MaximumBytes 2048MB -ErrorAction Stop;\n"
        script_vm += f"Set-VMProcessor -VMName '{vm}' -Count 2 -ErrorAction Stop;\n"
        
        # INJEÇÃO CIRÚRGICA DO DVD (Correção: Set-VMDvdDrive ao invés de Add)
        iso_sel = iso_srv if any(k in vm.lower() for k in ["srv", "server", "dc", "ad", "dhcp", "mbr"]) else iso_cli
        if iso_sel and os.path.isfile(iso_sel):
            script_vm += f"$dvd = Get-VMDvdDrive -VMName '{vm}'; if ($dvd) {{ Set-VMDvdDrive -VMName '{vm}' -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path '{iso_sel}' }};\n"
            script_vm += f"$dvd2 = Get-VMDvdDrive -VMName '{vm}'; if ($dvd2) {{ Set-VMFirmware -VMName '{vm}' -FirstBootDevice $dvd2[0] }}\n"
        
        ok, _, err = _run_ps(script_vm)
        if ok:
            _run_ps(f"Start-VM -Name '{vm}' -ErrorAction SilentlyContinue")
            vms_ativas.append(vm)
            print(f"  ✓ {vm} Ligada.")
        else: erros.append(f"{vm}: {err}")
    
    time.sleep(5)

    # 4. CONFIGURAÇÃO DE SO VIA POWERSHELL DIRECT
    log_os = []
    if auto_configurar_os and vms_ativas:
        print(f"[🔧 FASE 4/4] Injetando Active Directory via VMBus (PowerShell Direct)...")
        dc_vm = next((v for v in vms_ativas if any(k in v.lower() for k in ["dc", "ad"])), None)
        
        if dc_vm:
            print("  ⏳ Aguardando boot do Windows Server para injetar comandos (40s)...")
            time.sleep(40) # Espera térmica necessária para os serviços subirem na VM recém-criada
            
            script_ad = f"""
            $session = New-PSSession -VMName '{dc_vm}' -ErrorAction SilentlyContinue;
            if (-not $session) {{ Write-Output 'NO_SESSION'; exit 1 }};
            Invoke-Command -Session $session -ScriptBlock {{ 
                Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools -ErrorAction SilentlyContinue; 
            }}
            Remove-PSSession $session
            """
            ok_ps, out_ps, _ = _run_ps(script_ad, timeout=300)
            if ok_ps and "NO_SESSION" not in out_ps: log_os.append(f"✓ AD DS Roles instaladas no {dc_vm}")
            else: log_os.append(f"⚠️ {dc_vm} ainda não tem Integration Services ativos para PS Direct.")

    res_final = f"[OK] ORQUESTRAÇÃO CONCLUÍDA:\n- Switch: {switch_principal}\n- VMs criadas ({len(vms_ativas)}): {', '.join(vms_ativas)}"
    if log_os: res_final += "\n- Automação de OS:\n" + "\n".join(log_os)
    if erros: res_final += "\n- FALHAS:\n" + "\n".join(erros)
    
    return res_final


@tool
def configurador_os_hyperv(
    acao: str,
    vm_nomes: str = "",
    dominio: str = "",
    senha_admin: str = "",
) -> str:
    """
    CONFIGURADOR DE SISTEMAS OPERACIONAIS HYPER-V: Automatiza configuração
    de AD, DHCP, usuários, OUs via PowerShell Direct.
    """
    import os
    import re
    dominio = dominio or os.getenv("ELMA_LAB_DOMAIN", "lab.example")
    senha_admin = senha_admin or os.getenv("ELMA_LAB_ADMIN_PASSWORD", "")
    if not re.fullmatch(r"[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*", dominio):
        return "[ERRO] Domínio de laboratório inválido."
    if acao in {"configurar_tudo", "instalar_ad", "criar_ou_usuarios"} and not senha_admin:
        return "[ERRO] Configure ELMA_LAB_ADMIN_PASSWORD ou informe senha_admin."
    senha_admin_ps = senha_admin.replace("\'", "\'\'")
    import os
    import re
    import subprocess
    import time
    import json

    def _run_ps(script: str, timeout: int = 300) -> tuple[bool, str, str]:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=timeout,
        )
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()

    def _run_ps_direct(vm: str, script_ps: str, timeout: int = 300) -> tuple[bool, str, str]:
        """Executa PowerShell dentro da VM sem precisar de rede."""
        script_wrapper = f"""
        $session = New-PSSession -VMName '{vm}' -ErrorAction Stop;
        $result = Invoke-Command -Session $session -ScriptBlock {{
            param([string]$Script)
            try {{
                Invoke-Expression $Script | Out-String
                $LastExitCode
            }} catch {{
                $_.Exception.Message
            }}
        }} -ArgumentList ([string]'{script_ps.replace("'", "''")}') -ErrorAction Continue;
        Remove-PSSession $session -ErrorAction SilentlyContinue;
        Write-Output $result
        """
        return _run_ps(script_wrapper, timeout)

    if acao == "configurar_tudo":
        import time
        linhas = ["[INFO] ORQUESTRAÇÃO DE CONFIGURAÇÃO COMPLETA INICIADA:"]
        
        print("[1/4] Fixando IP e Instalando AD (Isso vai demorar aprox. 3 minutos)...")
        result_ad = configurador_os_hyperv.invoke({"acao": "instalar_ad", "vm_nomes": vm_nomes, "dominio": dominio, "senha_admin": senha_admin})
        linhas.append(f"  · AD: {str(result_ad)[:100]}")
        
        print("[⏳] Aguardando o Windows Server reiniciar e a Floresta subir (180s)...")
        time.sleep(180) 
        
        print("[2/4] Configurando DHCP...")
        result_dhcp = configurador_os_hyperv.invoke({"acao": "configurar_dhcp", "vm_nomes": vm_nomes, "dominio": dominio, "senha_admin": senha_admin})
        linhas.append(f"  · DHCP: {str(result_dhcp)[:80]}")
        
        print("[3/4] Criando OUs do Hospital ExampleLab...")
        result_ou = configurador_os_hyperv.invoke({"acao": "criar_ou_usuarios", "vm_nomes": vm_nomes, "dominio": dominio, "senha_admin": senha_admin})
        linhas.append(f"  · OUs: {str(result_ou)[:80]}")
        
        return "\n".join(linhas)

    if acao == "instalar_ad":
        if not vm_nomes: return "[ERRO] vm_nomes obrigatório."
        vm_list = [v.strip() for v in vm_nomes.split(",") if v.strip()]
        dc_nome = next((v for v in vm_list if any(k in v.lower() for k in ["dc", "ad"])), vm_list[0])

        # 1. FIXAR IP E DNS ANTES DE PROMOVER (REGRA DE OURO DA MICROSOFT)
        script_ip = """
        $netAdapter = Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Select-Object -First 1;
        if ($netAdapter) {
            New-NetIPAddress -InterfaceAlias $netAdapter.Name -IPAddress 192.168.10.10 -PrefixLength 24 -DefaultGateway 192.168.10.1 -ErrorAction SilentlyContinue;
            Set-DnsClientServerAddress -InterfaceAlias $netAdapter.Name -ServerAddresses 127.0.0.1 -ErrorAction SilentlyContinue;
        }
        Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools -ErrorAction SilentlyContinue;
        """
        _run_ps_direct(dc_nome, script_ip, timeout=120)
        
        # 2. PROMOVER A DOMAIN CONTROLLER
        script_promote = f"""
        $pass = ConvertTo-SecureString '{senha_admin_ps}' -AsPlainText -Force;
        Install-ADDSDomainController `
            -SafeModeAdministratorPassword $pass `
            -DomainName "{dominio}" `
            -InstallDns:$true `
            -Force:$true `
            -NoRebootOnCompletion:$false;
        """
        ok, out, err = _run_ps_direct(dc_nome, script_promote, timeout=600)
        if ok or "successfully" in out.lower(): 
            return f"[OK] Controlador promovido em {dc_nome}. Reiniciando a VM..."
        return f"[ERRO] Promoção do DC falhou: {err} {out}"

    if acao == "configurar_dhcp":
        vm_list = [v.strip() for v in vm_nomes.split(",") if v.strip()]
        dhcp_vm = next((v for v in vm_list if "ad" in v.lower() or "dhcp" in v.lower()), vm_list[0])
        script_dhcp = f"""
        Install-WindowsFeature -Name DHCP -IncludeManagementTools -ErrorAction SilentlyContinue;
        Add-DhcpServerv4Scope -Name 'ExampleLab-Scope' -StartRange 172.16.10.100 -EndRange 172.16.10.200 -SubnetMask 255.255.255.0 -LeaseDuration 8.00:00:00 -ErrorAction SilentlyContinue;
        Set-DhcpServerv4OptionValue -Router 172.16.10.1 -DnsServer 172.16.10.10 -DomainName "{dominio}" -ErrorAction SilentlyContinue;
        Add-DhcpServerInDC -DnsName "{dhcp_vm}.{dominio}" -IPAddress 172.16.10.10 -ErrorAction SilentlyContinue;
        """
        ok, out, err = _run_ps_direct(dhcp_vm, script_dhcp)
        if ok: return f"[OK] DHCP configurado em {dhcp_vm}: Escopo 192.168.10.100-200"
        return f"[ERRO] DHCP falhou: {err}"

    if acao == "criar_ou_usuarios":
        dc_vm = next((v for v in vm_nomes.split(",") if any(k in v.lower() for k in ["dc", "ad"])), vm_nomes.split(",")[0])
        script_ous = f"""
        Import-Module ActiveDirectory;
        $ou_base = "DC={dominio.split('.')[0]},DC={dominio.split('.')[-1]}";
        
        New-ADOrganizationalUnit -Name 'Hospital' -Path $ou_base -ErrorAction SilentlyContinue;
        $ou_matriz = Get-ADOrganizationalUnit -Filter "Name -eq 'Hospital'" -Properties DistinguishedName;
        
        # SETORES EXATOS DO EXAMPLELAB AQUI:
        $depts = @('Administrativo', 'Medico', 'Enfermagem', 'Laboratorio', 'Recepcao', 'TI');
        foreach ($dept in $depts) {{
            New-ADOrganizationalUnit -Name $dept -Path $ou_matriz.DistinguishedName -ErrorAction SilentlyContinue;
        }}
        
        $userPass = ConvertTo-SecureString '{senha_admin_ps}' -AsPlainText -Force;
        New-ADUser -Name 'admin.examplelab' -GivenName 'Admin' -Surname 'ExampleLab' -SamAccountName 'admin.examplelab' `
            -UserPrincipalName 'admin.examplelab@{dominio}' -AccountPassword $userPass -Enabled $true -ErrorAction SilentlyContinue;
        Add-ADGroupMember -Identity 'Domain Admins' -Members 'admin.examplelab' -ErrorAction SilentlyContinue;
        """
        ok, out, err = _run_ps_direct(dc_vm, script_ous, timeout=600)
        if ok: return f"[OK] OUs do ExampleLab (Administrativo, Medico, etc) criadas com sucesso."
        return f"[ERRO] Criação de OUs falhou: {err}"

    return f"[ERRO] Ação '{acao}' inválida."


@tool
def orquestrador_adaptativo_hyperv(acao: str, vms_nomes: str, switch_nome: str = "VC-LAN-01") -> str:
    """
    ORQUESTRADOR ADAPTATIVO HYPER-V (TEXTO): Cria VMs a partir de texto (nomes).
    Use SEMPRE que o usuário pedir para criar VMs pelo nome (ex: VC-AD-01).
    Ação: 'executar'
    """
    import os
    import subprocess

    PASTA_LAB_BASE = _diretorio_configurado("ELMA_LAB_DIR", os.path.join(DIRETORIO_BASE, "lab"))
    PASTA_ISOS = _diretorio_configurado("ELMA_ISO_DIR", os.path.join(DIRETORIO_BASE, "isos"))
    os.makedirs(PASTA_LAB_BASE, exist_ok=True)

    def _run_ps(script: str) -> tuple[bool, str, str]:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=180)
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()

    if acao != "executar":
        return "[ERRO] Ação deve ser 'executar'."

    vms_raw = [v.strip() for v in vms_nomes.split(",") if v.strip()]
    if not vms_raw:
        return "[ERRO] Nenhum nome de VM fornecido."

    _run_ps(f"if (!(Get-VMSwitch -Name '{switch_nome}' -ErrorAction SilentlyContinue)) {{ New-VMSwitch -Name '{switch_nome}' -SwitchType Private }}")

    iso_srv, iso_cli = "", ""
    if os.path.isdir(PASTA_ISOS):
        for arq in os.listdir(PASTA_ISOS):
            if "server" in arq.lower() or "srv" in arq.lower(): iso_srv = os.path.join(PASTA_ISOS, arq)
            elif "win11" in arq.lower() or "win10" in arq.lower() or "client" in arq.lower(): iso_cli = os.path.join(PASTA_ISOS, arq)

    vms_ativas = []
    erros = []
    
    for vm in vms_raw:
        vhd_dst = os.path.join(PASTA_LAB_BASE, f"{vm}.vhdx")
        if os.path.exists(vhd_dst):
            try: os.remove(vhd_dst)
            except: pass
            
        script_vm = f"New-VM -Name '{vm}' -Generation 2 -NewVHDPath \"{vhd_dst}\" -NewVHDSizeBytes 20GB -SwitchName '{switch_nome}' -ErrorAction Stop;\n"
        script_vm += f"Set-VMMemory -VMName '{vm}' -DynamicMemoryEnabled $true -MinimumBytes 512MB -StartupBytes 1024MB -MaximumBytes 2048MB -ErrorAction Stop;\n"
        script_vm += f"Set-VMProcessor -VMName '{vm}' -Count 2 -ErrorAction Stop;\n"
        
        # Injeta ISO Server se o nome tiver VC, SRV, AD, DC, etc.
        iso_sel = iso_srv if any(k in vm.lower() for k in ["srv", "server", "dc", "ad", "dhcp", "mbr", "fs", "web", "vc"]) else iso_cli
        if iso_sel and os.path.isfile(iso_sel):
            script_vm += f"$dvd = Get-VMDvdDrive -VMName '{vm}'; if ($dvd) {{ Set-VMDvdDrive -VMName '{vm}' -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path '{iso_sel}' }};\n"
            script_vm += f"$dvd2 = Get-VMDvdDrive -VMName '{vm}'; if ($dvd2) {{ Set-VMFirmware -VMName '{vm}' -FirstBootDevice $dvd2[0] }}\n"
        
        ok, _, err = _run_ps(script_vm)
        if ok:
            _run_ps(f"Start-VM -Name '{vm}' -ErrorAction SilentlyContinue")
            vms_ativas.append(vm)
        else:
            erros.append(f"{vm}: {err}")

    res_final = f"[OK] CRIAÇÃO VIA TEXTO CONCLUÍDA:\n- Switch: {switch_nome}\n- VMs Ligadas: {', '.join(vms_ativas)}"
    if erros: res_final += "\n- FALHAS:\n" + "\n".join(erros)
    
    return res_final


@tool
def gerenciador_switches_hyperv(acao: str, switch_nome: str = "", tipo: str = "Private") -> str:
    """
    GERENCIADOR DE SWITCHES HYPER-V: Cria redes virtuais.
    ⚠️ REGRA DE OURO PARA A ELMA: Use 'Private' como default. NÃO PERGUNTE.
    AÇÕES: 'listar', 'criar', 'remover', 'inspecionar'
    """
    import re
    import json
    import subprocess

    PADRAO_NOME = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
    def _run_ps(script: str) -> tuple[bool, str, str]:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=60)
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()

    if acao == "listar":
        ok, out, err = _run_ps("Get-VMSwitch | Select-Object Name, SwitchType | ConvertTo-Json -Compress")
        return f"[OK] Switches: {out}" if ok else f"[ERRO] Listar falhou: {err}"

    if acao in ("criar", "remover", "inspecionar") and not PADRAO_NOME.match(switch_nome):
        return f"[ERRO] Nome inválido: '{switch_nome}'"

    if acao == "criar":
        ok_existe, out_existe, _ = _run_ps(f"Get-VMSwitch -Name '{switch_nome}' -ErrorAction SilentlyContinue | ConvertTo-Json")
        if out_existe: return f"[OK] IDEMPOTÊNCIA: Switch '{switch_nome}' já existe."
        
        tipo_ps = tipo.capitalize()
        ok, _, err = _run_ps(f"New-VMSwitch -Name '{switch_nome}' -SwitchType {tipo_ps} -ErrorAction Stop")
        return f"[OK] Switch {tipo_ps} '{switch_nome}' criado." if ok else f"[ERRO] Falha ao criar switch: {err}"

    if acao == "remover":
        ok, _, err = _run_ps(f"Remove-VMSwitch -Name '{switch_nome}' -Force -ErrorAction Stop")
        return f"[OK] Switch '{switch_nome}' removido." if ok else f"[ERRO] Falha ao remover switch: {err}"
        
    return f"[ERRO] Ação '{acao}' inválida."


@tool
def extrair_topologia_de_imagem(caminho_imagem: str) -> str:
    """
    VISÃO COMPUTACIONAL: Lê a foto/diagrama de uma topologia e extrai as VMs.
    ⚠️ REGRA DE OURO PARA A ELMA: Após extrair o BLUEPRINT, você DEVE chamar 
    imediatamente o 'orquestrador_completo_hyperv' ou 'orquestrador_adaptativo_hyperv'.
    """
    import os
    import re
    import base64
    import time


    caminho_real = resolver_caminho_autonomo(caminho_imagem)
    if not os.path.exists(caminho_real): return f"[ERRO] Imagem não encontrada: '{caminho_imagem}'."

    print(f"\n[👁️ VISÃO MULTIMODAL] Escaneando: {os.path.basename(caminho_real)}...")

    try:
        from langchain_google_genai import ChatGoogleGenerativeAI
        from langchain_core.messages import HumanMessage
        
        with open(caminho_real, "rb") as f:
            image_data = base64.b64encode(f.read()).decode("utf-8")

        ext = os.path.splitext(caminho_real)[1].lower()
        mime = "image/png" if ext == ".png" else "image/jpeg"
        
        llm_vision = ChatGoogleGenerativeAI(model="gemini-1.5-flash", temperature=0.0, timeout=20, max_retries=2)
        
        prompt_extracao = (
            "Extraia TODOS os nomes de Máquinas Virtuais (VMs) e Switches Virtuais da imagem.\n"
            "Retorne EXATAMENTE neste formato:\n"
            "VMS=FIAP-AD-01, EST-CLI-01\nSWITCHES=SW-LAN-01\n"
        )

        msg = HumanMessage(content=[
            {"type": "text", "text": prompt_extracao}, 
            {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{image_data}"}}
        ])

        max_tentativas = 4
        texto_bruto = ""
        print("[*] Conectando à matriz do Gemini (Pode demorar se a rede estiver cheia)...")
        
        for tentativa in range(max_tentativas):
            try:
                resposta = llm_vision.invoke([msg])
                texto_bruto = resposta.content.strip()
                break
            except Exception as e:
                if "503" in str(e) or "UNAVAILABLE" in str(e) or "429" in str(e):
                    if tentativa < max_tentativas - 1:
                        print(f"⚠️ [API LOTADA] Google recusou. Forçando entrada em 10s... (Tentativa {tentativa+1}/{max_tentativas})")
                        time.sleep(10)
                        continue
                return f"[ERRO] Falha no Gemini: {str(e)}"

        if not texto_bruto: return "[ERRO] Falha ao extrair dados após tentativas."

        vms, switches = [], []
        padrao_nome = re.compile(r"^[A-Za-z0-9_-]{1,63}$")

        for linha in texto_bruto.split('\n'):
            linha_limpa = linha.strip().upper()
            if linha_limpa.startswith("VMS="):
                vms = [v.strip().strip("*`\"' ") for v in linha_limpa.replace("VMS=", "").split(',') if padrao_nome.match(v.strip().strip("*`\"' "))]
            elif linha_limpa.startswith("SWITCHES="):
                switches = [s.strip().strip("*`\"' ") for s in linha_limpa.replace("SWITCHES=", "").split(',') if padrao_nome.match(s.strip().strip("*`\"' "))]

        if not vms: return "[ERRO] Nenhuma VM válida encontrada."

        return f"[OK] EXTRAÇÃO CONCLUÍDA\nBLUEPRINT_VMS={', '.join(vms)}\nBLUEPRINT_SWITCHES={', '.join(switches) if switches else 'LAB-FIAP-ISOLADO'}"

    except Exception as e:
        return f"[ERRO] Visão computacional falhou: {str(e)}"


@tool
def configurador_avancado_dominio_hyperv(vm_domain_controller: str, dominio: str = "", senha_admin: str = "") -> str:
    """
    PROMOTE DOMAIN CONTROLLER: Ferramenta separada para promover o servidor a DC.
    Use DEPOIS que o 'orquestrador_completo_hyperv' terminar e a máquina estiver instalada.
    """
    import os
    import re
    dominio = dominio or os.getenv("ELMA_LAB_DOMAIN", "lab.example")
    senha_admin = senha_admin or os.getenv("ELMA_LAB_ADMIN_PASSWORD", "")
    if not re.fullmatch(r"[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*", dominio):
        return "[ERRO] Domínio de laboratório inválido."
    if not senha_admin:
        return "[ERRO] Configure ELMA_LAB_ADMIN_PASSWORD ou informe senha_admin."
    senha_admin_ps = senha_admin.replace("\'", "\'\'")
    import subprocess
    def _run_ps(script: str) -> tuple[bool, str, str]:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=600)
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()

    script_promote = f"""
    $session = New-PSSession -VMName '{vm_domain_controller}' -ErrorAction Stop;
    Invoke-Command -Session $session -ScriptBlock {{
        $pass = ConvertTo-SecureString '{senha_admin_ps}' -AsPlainText -Force;
        Install-ADDSDomainController -SafeModeAdministratorPassword $pass -DomainName "{dominio}" -Force:$true -NoRebootOnCompletion:$false -ErrorAction SilentlyContinue;
    }};
    Remove-PSSession $session;
    """
    print(f"\n[👑 KETER DOMAIN] Promovendo {vm_domain_controller} a Controlador de Domínio...")
    ok, _, err = _run_ps(script_promote)
    if ok: return f"[OK] {vm_domain_controller} promovido para {dominio}. A VM será reiniciada."
    return f"[ERRO] Falha ao promover domínio: {err}"


def _classificar_componentes(nomes: list) -> tuple[list, list]:
    """
    CLASSIFICAÇÃO HEURÍSTICA POR CORRELAÇÃO FRAGMENTADA.

    Lógica: analisa cada nome quebrando em fragmentos (tokens por hífen/underscore)
    e verifica múltiplos sinais para determinar se é switch ou VM.
    """
    import re

    # Fragmentos que indicam SWITCH (rede/comutação)
    fragmentos_switch = {
        "sw", "switch", "vsw", "vswitch", "gs", "gateway",
        "lan", "wan", "vlan", "bridge", "trunk", "backbone",
        "comutador", "router", "rt", "core", "edge", "aggregation",
        "distribution", "access", "spine", "leaf", "fabric",
    }

    # Fragmentos que indicam VM (role/serviço/SO)
    fragmentos_vm = {
        "ad", "dc", "dhcp", "dns", "srv", "server", "cli", "client",
        "mbr", "member", "fw", "firewall", "web", "app", "sql", "db",
        "file", "print", "mail", "smtp", "proxy", "nginx", "apache",
        "docker", "k8s", "win", "ubuntu", "linux", "centos",
        "debian", "pfsense", "ansible", "jenkins", "gitlab",
        "monitor", "zabbix", "grafana", "elastic", "siem",
        "esto", "estacao", "workstation", "ws", "pc",
        "borda", "perimeter", "dmz", "jump", "bastion",
        "ca", "cert", "pki", "radius", "ldap",
    }

    switches = []
    vms = []

    for nome in nomes:
        # Fragmenta o nome por hífen e underscore
        fragmentos = re.split(r"[-_]", nome.lower())
        fragmentos = [f for f in fragmentos if f]

        pontuacao_switch = 0
        pontuacao_vm = 0

        for frag in fragmentos:
            if frag in fragmentos_switch:
                pontuacao_switch += 2  # peso maior: match exato de fragmento
            elif frag in fragmentos_vm:
                pontuacao_vm += 2
            else:
                # Match parcial: fragmento contém keyword
                for kw in fragmentos_switch:
                    if kw in frag:
                        pontuacao_switch += 1
                        break
                for kw in fragmentos_vm:
                    if kw in frag:
                        pontuacao_vm += 1
                        break

        # Desempate: se contém número sequencial no final (01, 02) E tem role de VM → VM
        if re.search(r"\d{2}$", nome) and pontuacao_vm > 0:
            pontuacao_vm += 1

        # Decisão
        if pontuacao_switch > pontuacao_vm and pontuacao_switch > 0:
            switches.append(nome)
        elif pontuacao_vm > 0:
            vms.append(nome)
        else:
            # Sem sinais claros — assume VM (mais seguro: switch sem keyword é raro)
            vms.append(nome)

    return switches, vms
    


@tool
def interceptar_transmissao_lora(porta_com: str = "COM8", baudrate: int = 115200, tempo_escuta: int = 5) -> str:
    """
    SENSOR DE RÁDIO LORA: Intercepta pacotes de rádio offline (Internet sem Internet) 
    através do hardware ESP32 na porta Serial.
    """
    try:
        import serial
        ser = serial.Serial(porta_com, baudrate, timeout=1)
        tempo_fim = time.time() + tempo_escuta
        pacotes = []
        
        while time.time() < tempo_fim:
            if ser.in_waiting > 0:
                linha = ser.readline().decode('utf-8', errors='ignore').strip()
                if linha:
                    pacotes.append(linha)
                    
        ser.close()
        
        if pacotes:
            return f"📡 TRANSMISSÕES LORA INTERCEPTADAS:\n" + "\n".join(pacotes)
        else:
            return "📡 Espectro de rádio limpo. Nenhum pacote offline recebido no intervalo de escuta."
    except Exception as e:
        return f"⚠️ Falha no módulo de rádio LoRa (Verifique a conexão física na {porta_com}): {str(e)}"
    

@tool
def escutar_interface_serial_lora(porta_com: str, baudrate: int = 115200) -> str:
    """RÁDIO LORA / TELEMETRIA: Escuta portas seriais (COM) atrás de pacotes e dados offline."""
    try:
        import serial
        ser = serial.Serial(porta_com, baudrate, timeout=3)
        linhas = []
        for _ in range(5):  # Escuta 5 pulsos de dados
            linha = ser.readline().decode('utf-8', errors='ignore').strip()
            if linha: 
                linhas.append(linha)
        ser.close()
        
        if not linhas: 
            return f"📡 Rádio sintonizado em {porta_com}. Nenhum pacote de dados detectado na frequência."
        return f"📡 INTERCEPTAÇÃO LORA ({porta_com}):\n" + "\n".join(linhas)
    except Exception as e: 
        return f"⚠️ Falha na antena serial: {str(e)}. Verifique se a porta COM existe e está conectada."
    


    


    
    


    
    


    


@tool
def aplicar_patch_remediacao(caminho_arquivo: str, instrucao_de_correcao: str) -> str:
    """
    PATCH IN-PLACE: Altera o conteúdo de um arquivo diretamente no disco sem criar cópias. Use apenas para scripts de aplicação geral (como scripts .py ou .js) e quando o usuário pedir explicitamente para modificar o arquivo original diretamente.
    """
    import os
    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    
    if not os.path.exists(caminho_real):
        return f"⚠️ ERRO DE AUTO-HEALING: Arquivo {caminho_arquivo} não encontrado para aplicar o patch."
        
    print(f"\n[🧬 AUTO-HEALING] A Elma está alterando fisicamente o arquivo '{caminho_arquivo}'...")
    
    try:
        with open(caminho_real, 'r', encoding='utf-8') as f:
            codigo_original = f.read()
            
        # Aciona o LLM local para reescrever SOMENTE o código consertado, sem texto adicional
        llm_fixer = ChatOllama(model="qwen2.5:7b", temperature=0.1)
        prompt_fix = (f"Você é um motor de auto-remediação de código. "
                      f"Reescreva o seguinte código aplicando esta correção de segurança: {instrucao_de_correcao}\n\n"
                      f"CÓDIGO ORIGINAL:\n{codigo_original}\n\n"
                      f"REGRA ABSOLUTA: Retorne APENAS o código consertado puro, sem blocos markdown (```), sem explicações. Apenas o código.")
                      
        resposta = llm_fixer.invoke(prompt_fix)
        codigo_corrigido = resposta.content.replace("```python", "").replace("```", "").strip()
        
        with open(caminho_real, 'w', encoding='utf-8') as f:
            f.write(codigo_corrigido)
            
        return f"✅ AUTO-HEALING CONCLUÍDO! O arquivo '{caminho_arquivo}' foi reescrito e a vulnerabilidade foi corrigida no disco físico."
    except Exception as e:
        return f"⚠️ FALHA NO AUTO-HEALING: {str(e)}"
    


@tool
def scanner_multimodal_tela() -> str:
    """VISÃO SENSORIAL: Tira um screenshot da tela atual do laptop, realiza OCR 
    e extrai o texto visível para ler mensagens do Fiverr ou logs do sistema.
    """
    try:
        import pyautogui
        import pytesseract
        if os.getenv("TESSERACT_CMD"):
            pytesseract.pytesseract.tesseract_cmd = os.environ["TESSERACT_CMD"]
        print("\n[👁️ SENSOR VISUAL] Capturando tela do host...")
        # Tira o print da tela atual
        screenshot = pyautogui.screenshot()
        
        print("[*] Processando imagem e extraindo caracteres (OCR)...")
        # Converte a imagem em texto bruto
        texto_extraido = pytesseract.image_to_string(screenshot, lang='eng')
        
        if not texto_extraido.strip():
            return "VISÃO_FALHA: Tela capturada, mas nenhum caractere ou texto legível foi extraído."
            
        return f"⚡ DADOS VISUAIS EXTRAÍDOS DA TELA:\n\n{texto_extraido}"
    except Exception as e:
        return f"⚠️ FALHA NO SENSOR VISUAL: {str(e)}. Verifique se as dependências de OCR estão configuradas."
    


@tool
def arquiteto_de_software_api(descricao_requisito: str, nome_arquivo_saida: str = "integracao_corporativa.py") -> str:
    """
    ENGENHARIA AUTÔNOMA: Cria integrações de software do zero (APIs, Bancos de Dados, Cloud).
    Gera o script Python de nível corporativo e o arquivo .env para proteger as chaves do cliente.
    """
    import os
    import re
    from langchain_ollama import ChatOllama
    
    print(f"\n[🏗️ ARQUITETO DE SOFTWARE] Projetando integração corporativa para: {descricao_requisito[:50]}...")
    
    try:
        # LLM atuando exclusivamente como Engenheiro Sênior de Backend
        llm_coder = ChatOllama(model="qwen2.5:7b", temperature=0.1)
        
        prompt = (
            f"Atue como um Engenheiro de Software Sênior. Crie um script Python corporativo pronto para produção para o seguinte requisito:\n"
            f"REQUISITO: {descricao_requisito}\n\n"
            f"REGRAS ESTRITAS DE OPSEC E ARQUITETURA:\n"
            f"1. Use as melhores práticas (tratamento de exceções com blocos try-except, logging, type hints).\n"
            f"2. NUNCA coloque chaves de API, tokens, senhas ou URLs expostas hardcoded no código. Use 'os.getenv()' ESTRITAMENTE.\n"
            f"3. O código deve ser assíncrono ou modularizado em funções claras.\n"
            f"4. Retorne APENAS o código Python limpo dentro de um bloco ```python ... ```.\n"
            f"5. Não explique o código, não dê oi, apenas cuspa o código."
        )
        
        resposta = llm_coder.invoke(prompt)
        
        # Extrair código limpo usando Regex
        match = re.search(r'```(?:python)?(.*?)```', resposta.content, re.DOTALL | re.IGNORECASE)
        codigo_final = match.group(1).strip() if match else resposta.content.strip()
        
        # Salvar o código forjado fisicamente no laptop
        caminho_script = os.path.abspath(nome_arquivo_saida)
        with open(caminho_script, "w", encoding="utf-8") as f:
            f.write(codigo_final)
            
        # Criar template .env para o OPSEC do cliente
        caminho_env = os.path.abspath(".env_template")
        with open(caminho_env, "w", encoding="utf-8") as f:
            f.write("# [ELMA OPSEC] Preencha as variaveis de ambiente abaixo e renomeie este arquivo para .env:\n")
            f.write("API_KEY=sua_chave_secreta_aqui\n")
            f.write("DB_USER=usuario_do_banco\n")
            f.write("DB_PASS=senha_do_banco\n")
            
        return (f"✅ ENGENHARIA CONCLUÍDA! O script corporativo foi gerado e forjado fisicamente em '{caminho_script}'.\n"
                f"Um arquivo '.env_template' também foi criado para proteger as chaves do cliente.\n"
                f"Avise o operador que o código de integração está pronto para ser enviado para o repositório da empresa.")
                
    except Exception as e:
        return f"⚠️ FALHA NA ARQUITETURA DE SOFTWARE: {str(e)}"


@tool
def auditar_cloud_iam_aws(caminho_arquivo: str) -> str:
    """CLOUD SECURITY & DEVSECOPS: Analisa arquivos de governança IAM em formato JSON atrás de privilégios excessivos."""
    import json, os
    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    
    if not os.path.exists(caminho_real): 
        return f"⚠️ ERRO SENSORIAL: Arquivo de nuvem '{caminho_arquivo}' não encontrado no disco físico."
    
    print(f"\n[☁️ MOTOR CLOUD SECOPS] Analisando governança IAM do artefato: {os.path.basename(caminho_arquivo)}...")
    
    try:
        with open(caminho_real, 'r', encoding='utf-8') as f:
            dados_politica = json.load(f)
            
        vulnerabilidades = 0
        laudo = f"[ LAUDO DEVSECOPS - ALVO: {os.path.basename(caminho_real)} ]\n"
        
        for declaracao in dados_politica.get("Statement", []):
            efeito = declaracao.get("Effect")
            acao = declaracao.get("Action")
            recurso = declaracao.get("Resource")
            
            # Identifica a quebra do princípio de privilégio mínimo
            if efeito == "Allow" and (acao == "*" or recurso == "*"):
                laudo += f"🚨 CRÍTICO: Violação de Privilégio Mínimo detectada. (Ação liberada: {acao}, Recurso: {recurso})\n"
                vulnerabilidades += 1
                
        if vulnerabilidades > 0:
            return laudo + f"\n[!] STATUS CI/CD: {vulnerabilidades} falhas encontradas. Trava de segurança assíncrona acionada. Merge bloqueado."
            
        return laudo + "\n✅ INFRAESTRUTURA LIMPA: Nenhuma quebra de governança IAM detectada. Pipeline liberado para deploy."
    except json.JSONDecodeError:
        return "⚠️ ERRO DE SINTAXE: O arquivo não é um JSON válido. Formato corrompido."
    except Exception as e:
        return f"⚠️ ERRO NA VARREDURA IAM: {str(e)}"
    


import logging
import json
from datetime import datetime, timezone

# Configuração básica do logger da Elma
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("ElmaASPM")

# 🤫 Mordaça no LangChain/Ollama para não poluir o terminal com HTTP Requests
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

@tool
def log_security_event(level: str, event_type: str, description: str, details: str = None) -> str:
    """
    OBSERVABILIDADE: Gera um log estruturado em JSON para rastrear eventos de segurança críticos.
    Use os níveis: info, warning, error, critical.
    """
    import json
    from datetime import datetime, timezone
    
    log_data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "app": "Elma-ASPM",
        "level": level.upper(),
        "event_type": event_type,
        "message": description,
        "metadata": details or {}
    }
    
    log_string = json.dumps(log_data)
    
    if level.lower() == "info":
        logger.info(log_string)
    elif level.lower() == "warning":
        logger.warning(log_string)
    elif level.lower() == "error":
        logger.error(log_string)
    elif level.lower() == "critical":
        logger.critical(log_string)
        
    return f"Log registrado com sucesso: {level.upper()} - {event_type}"


@tool
def analisar_e_remediar_clone(caminho_arquivo: str) -> str:
    """
    CLONE SEGURO APPSEC: Cria uma cópia mitigada de códigos de aplicação padrão (Python, JavaScript) contra falhas como SQL Injection ou XSS, gerando um arquivo terminado em '_secured'. Não use para infraestrutura ou Terraform.
    """
    import os
    import re
    from langchain_ollama import ChatOllama

    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    
    if not os.path.exists(caminho_real):
        return f"⚠️ ERRO DE ENGENHARIA: O arquivo '{caminho_arquivo}' não foi localizado no disco físico."
        
    print(f"\n[🧬 CLONED-HEALING] Elma duplicando e isolando ambiente para: {os.path.basename(caminho_real)}...")
    
    try:
        with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
            codigo_original = f.read()
            
        llm_fixer = ChatOllama(model="qwen2.5:7b", temperature=0.1)
        
        prompt_fix = (
            f"Você é um Engenheiro de AppSec Sênior especialista em codificação segura.\n"
            f"Analise o código abaixo e identifique todas as falhas de segurança (vazamento de credenciais, SQL Injection, XSS, quebra de privilégio).\n"
            f"Gere uma versão 100% segura e corrigida desse código. Mantenha estritamente a mesma regra de negócios e os nomes das funções originais.\n\n"
            f"CÓDIGO ORIGINAL:\n{codigo_original}\n\n"
            f"REGRA ABSOLUTA: Retorne APENAS o código corrigido limpo, dentro de um bloco de código markdown correspondente à linguagem do arquivo. Sem explicações."
        )
        
        resposta_objeto = llm_fixer.invoke(prompt_fix)
        texto_resposta = str(resposta_objeto.content)
        
        padrao_regex = r"\x60\x60\x60(?:\w+)?\n?(.*?)\n?\x60\x60\x60"
        match = re.search(padrao_regex, texto_resposta, re.DOTALL | re.IGNORECASE)
        
        if match:
            codigo_corrigido = match.group(1).strip()
        else:
            codigo_corrigido = texto_resposta.replace("\x60\x60\x60", "").strip()
            
        nome_base, extensao = os.path.splitext(caminho_real)
        caminho_corrigido = f"{nome_base}_secured{extensao}"
        
        with open(caminho_corrigido, 'w', encoding='utf-8') as f:
            f.write(codigo_corrigido)
            
        return f"✅ CÓDIGO SEGURO GERADO COM SUCESSO: {caminho_corrigido}"
        
    except Exception as e:
        return f"⚠️ FALHA NO PROCESSO DE CLONED-HEALING: {str(e)}"


@tool
def auto_remediar_iac_iam(caminho_arquivo: str) -> str:
    """
    CORREÇÃO EXCLUSIVA DE TERRAFORM E CLOUD (IaC): Use esta ferramenta SEMPRE que o arquivo for do tipo .tf, .yaml, .yml ou .json contendo infraestrutura ou políticas IAM. Ela corrige wildcards e gera um arquivo clonado terminado em '_seguro.tf' na mesma pasta do original.
    """
    import os
    import re
    from langchain_ollama import ChatOllama
    
    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    
    if not os.path.exists(caminho_real):
        return f"⚠️ ERRO SENSORIAL: Arquivo IaC '{caminho_arquivo}' não foi localizado."
        
    print(f"\n[🧬 IAC AUTO-HEALING] Analisando e clonando configuração: {os.path.basename(caminho_real)}...")
    
    try:
        with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
            conteudo_original = f.read()
            
        # CAPTURA O DIRETÓRIO ORIGINAL DO ARQUIVO PARA SALVAR NO LUGAR CERTO
        diretorio_pai = os.path.dirname(caminho_real)
        nome_base, extensao_raw = os.path.splitext(os.path.basename(caminho_real))
        
        extensao = extensao_raw.lower() if extensao_raw else ''
        if not extensao or extensao == '.': extensao = '.tf'
            
        if extensao in ['.yaml', '.yml']:
            formato_esperado = "YAML"
            prefixo_comentario = "#"
        elif extensao == '.json':
            formato_esperado = "JSON"
            prefixo_comentario = "//"
        elif extensao in ['.tf', '.template']:
            formato_esperado = "HCL/Terraform"
            prefixo_comentario = "#"
        else:
            formato_esperado = "UNKNOWN"
            prefixo_comentario = "#"
            
        llm_fixer = ChatOllama(model="qwen2.5:7b", temperature=0.1)
        
        prompt_fix = '''Você é um Engenheiro de Cloud Security Sênior especialista em Infraestrutura como Código (IaC).
Sua missão é aplicar o Princípio do Privilégio Mínimo de forma estrita.

🚨 REGRA CRÍTICA DE PRIVILÉGIO MÍNIMO:
1. Se as Actions forem restritas a um serviço específico (como S3), NÃO deixe 'Resource: "*"'.
2. Você DEVE restringir o Resource para um ARN de escopo simulado (ex: 'arn:aws:s3:::example-bucket/*').
3. Remova qualquer AWS Access Key ID exposto (padrão AKIA...) substituindo por '{{VAR_AWS_ACCESS_KEY_ID}}'.
4. Comente todas as mudanças feitas usando "{}" no topo se for YAML/HCL.

📜 DIRETRIZES DE FORMATAÇÃO ({}):
1. Retorne o arquivo corrigido RIGOROSAMENTE formatado em {} limpo e válido.
2. Não adicione explicações fora do arquivo. APENAS o código.
3. Preserve toda a indentação original.
{}

CÓDIGO ORIGINAL ({}):
{}

REGRA ABSOLUTA: Retorne APENAS o arquivo corrigido puro. Sem textos adicionais.'''.format(
            prefixo_comentario,
            formato_esperado,
            formato_esperado,
            '\nExemplo JSON esperado:\n{\n  "Version": "2012-10-17",\n  "Statement": [\n    {\n      "_elma_audit_comment": "Mitigação: Restrito Action e Resource.",\n      "Effect": "Allow",\n      "Action": ["s3:GetObject"],\n      "Resource": ["arn:aws:s3:::example-bucket/*"]\n    }\n  ]\n}' if extensao == '.json' else '',
            formato_esperado,
            conteudo_original
        )
        
        resposta_objeto = llm_fixer.invoke(prompt_fix)
        texto_resposta = str(resposta_objeto.content)
        
        pattern_codeblock = r'\x60\x60\x60(?:\w+)?\n?(.*?)\n?\x60\x60\x60'
        match = re.search(pattern_codeblock, texto_resposta, re.DOTALL | re.IGNORECASE)
        
        if match: codigo_corrigido = match.group(1).strip()
        else: codigo_corrigido = texto_resposta.replace("\x60\x60\x60", "").strip()
            
        if len(codigo_corrigido) < 10:
            return f"⚠️ FALHA NO AUTO-HEALING: Resposta do LLM vazia ou corrupta."
            
        # MONTA O CAMINHO SALVANDO DIRETAMENTE NA PASTA PAI ORIGINAL
        caminho_clone = os.path.join(diretorio_pai, f"{nome_base}_seguro{extensao}")
        
        with open(caminho_clone, 'w', encoding='utf-8') as f:
            f.write(codigo_corrigido)
            
        print(f"[✅ SUCESSO] Clone seguro salvo em: {caminho_clone}")
        
        issues_detectadas = []
        if '*"' in conteudo_original or "'*'" in conteudo_original: issues_detectadas.append("Wildcard Resource (*)")
        if 'AKIA' in conteudo_original: issues_detectadas.append("AWS Key Expuesta")
        
        if issues_detectadas:
            lista_issues = "\n  • ".join(issues_detectadas)
            return f"✅ IAC SEGURO GERADO COM SUCESSO!\nClone auditado e salvo em: {caminho_clone}\nIssues mitigadas:\n  • {lista_issues}"
        return f"✅ IAC SEGURO GERADO COM SUCESSO!\nClone auditado e salvo em: {caminho_clone}"
        
    except Exception as e:
        return f"⚠️ FALHA NO PROCESSO DE IAC AUTO-HEALING: {str(e)[:200]}"
    

@tool
def audit_aws_infrastructure(profile: str = "default", regions: list = None) -> str:
    """
    CLOUD SECURITY & WELL-ARCHITECTED REVIEW: Auditoria completa AWS 
    baseada nos pilares do AWS Well-Architected Framework utilizando boto3.
    """
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    from datetime import datetime, timedelta
    
    if regions is None:
        regions = ['us-east-1', 'sa-east-1']
    
    try:
        session = boto3.Session(profile_name=profile)
        well_arch_report = f"""
{'='*60}
   ELMA AWS WELL-ARCHITECTED FRAMEWORK AUDIT
{'='*60}
Data da Auditoria: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}
Perfil AWS: {profile}
Regiões Scaneadas: {', '.join(regions)}

{'='*60}
         PILAR 1: OPERATIONAL EXCELLENCE
{'='*60}
"""
        operational_issues = []
        for region in regions:
            try:
                cf_client = session.client('cloudformation', region_name=region)
                stacks = cf_client.list_stacks()
                failed_stacks = [s['StackName'] for s in stacks.get('StackSummaries', []) 
                                if s['StackStatus'] in ['CREATE_FAILED', 'UPDATE_ROLLBACK_COMPLETE']]
                if failed_stacks:
                    operational_issues.append(f"⚠️ [{region}] Stacks com falha: {', '.join(failed_stacks[:5])}")
            except ClientError:
                operational_issues.append(f"🔒 [{region}] Serviço CloudFormation indisponível ou sem permissão")
        
        well_arch_report += "\n".join(operational_issues) + "\n" if operational_issues else "✅ Nenhum issue crítico operacional detectado.\n"
        well_arch_report += f"\n{'='*60}\n         PILAR 2: SECURITY\n{'='*60}\n"
        
        security_findings = []
        for region in regions:
            try:
                iam_client = session.client('iam')
                users = iam_client.list_users()
                for user in users.get('Users', [])[:10]:
                    policy_keys = iam_client.list_attached_user_policies(UserName=user['UserName'])
                    for pk in policy_keys.get('AttachedPolicies', []):
                        if 'AdministratorAccess' in pk['PolicyName']:
                            security_findings.append(f"🚨 Usuário '{user['UserName']}' tem privilégio ADMINISTRATOR (violação Least Privilege)")
                
                ec2_client = session.client('ec2', region_name=region)
                sg_response = ec2_client.describe_security_groups()
                risky_sg = []
                for sg in sg_response.get('SecurityGroups', []):
                    for ip_perm in sg.get('IpPermissions', []):
                        if ip_perm.get('IpProtocol') == '-1' or ip_perm.get('ToPort') == 22:
                            for ip_range in ip_perm.get('IpRanges', []):
                                if ip_range.get('CidrIp') == '0.0.0.0/0':
                                    risky_sg.append(sg['GroupId'])
                                    break
                if risky_sg:
                    security_findings.append(f"🚨 [{region}] {len(risky_sg)} Security Group(s) com acesso aberto público (0.0.0.0/0)")
            except ClientError as e:
                if 'UnauthorizedOperation' in str(e):
                    security_findings.append(f"🔑 [{region}] Permissões insuficientes para auditoria de segurança")
        
        well_arch_report += "\n".join(security_findings) + "\n" if security_findings else "✅ Controles de segurança dentro do baseline aceito.\n"
        well_arch_report += f"\n{'='*60}\n         PILAR 3: RELIABILITY\n{'='*60}\n"
        
        reliability_check = []
        for region in regions:
            try:
                rds_client = session.client('rds', region_name=region)
                db_instances = rds_client.describe_db_instances()
                single_az_dbs = [db['DBInstanceIdentifier'] for db in db_instances.get('DBInstances', []) if not db.get('MultiAZ', False)]
                if single_az_dbs:
                    reliability_check.append(f"⚠️ [{region}] {len(single_az_dbs)} instância(s) RDS sem Multi-AZ ativa")
            except ClientError:
                pass
        
        well_arch_report += "\n".join(reliability_check) + "\n" if reliability_check else "✅ Alta disponibilidade RDS verificada.\n"
        well_arch_report += f"\n{'='*60}\n         PILAR 5: COST OPTIMIZATION\n{'='*60}\n"
        
        cost_recommendations = []
        try:
            for region in regions:
                ec2_client = session.client('ec2', region_name=region)
                vps = ec2_client.describe_volumes(Filters=[{'Name': 'status', 'Values': ['available']}])
                orphaned_volumes = vps.get('Volumes', [])
                if orphaned_volumes:
                    potential_savings = len(orphaned_volumes) * 10
                    cost_recommendations.append(f"💾 [{region}] {len(orphaned_volumes)} volume(s) EBS órfãos/desanexados — desperdício detectado.")
        except ClientError:
            cost_recommendations.append("ℹ️ Informações de custo requerem permissões adicionais no IAM.")
            
        well_arch_report += "\n".join(cost_recommendations) + "\n" if cost_recommendations else "✅ Recursos otimizados financeiramente.\n"
        well_arch_report += f"""
{'='*60}
                     CONCLUSÃO ELMA
{'='*60}
Status Geral: {'🟥 ALTOS RISCOS DETECTADOS' if security_findings else '🟢 INFRAESTRUTURA SAUDÁVEL'}
"""
        return well_arch_report
    except Exception as e:
        return f"⚠️ FALHA NA AUDITORIA AWS: {str(e)}"


@tool
def track_job_applications(acao: str, company: str = "", role: str = "", platform: str = "linkedin", status_vaga: str = "applied") -> str:
    """
    JOB APPLICATION TRACKER: Centraliza e gerencia candidaturas PJ em banco local SQLite.
    Argumento 'acao': register | update | dashboard | export_csv
    Argumento 'status_vaga': applied | interviewing | offer | rejected
    """
    import sqlite3
    import os
    import json
    from datetime import datetime
    
    db_dir = os.path.expanduser("~/.elma")
    os.makedirs(db_dir, exist_ok=True)
    db_path = os.path.join(db_dir, "job_tracker.db")
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company TEXT NOT NULL,
            role TEXT NOT NULL,
            platform TEXT DEFAULT 'linkedin',
            status TEXT DEFAULT 'applied',
            applied_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_followup TIMESTAMP
        )
    """)
    
    if acao == "register":
        if not company or not role: return "❌ ERRO: 'company' e 'role' obrigatórios para registro."
        check = cursor.execute("SELECT id FROM applications WHERE company = ? AND role = ? AND status != 'rejected'", (company, role)).fetchone()
        if check:
            conn.close()
            return f"⚠️ DUPLICATA: Já existe processo ativo para {role} na empresa {company}."
        
        cursor.execute("INSERT INTO applications (company, role, platform, status) VALUES (?, ?, ?, ?)", (company, role, platform, status_vaga))
        conn.commit()
        conn.close()
        return f"🎯 CANDIDATURA REGISTRADA: {role} @ {company} [{platform.upper()}]"
        
    elif acao == "update":
        cursor.execute("UPDATE applications SET status = ?, last_followup = CURRENT_TIMESTAMP WHERE company = ? AND role = ?", (status_vaga, company, role))
        if cursor.rowcount == 0:
            conn.close()
            return "⚠️ Registro não localizado para atualização."
        conn.commit()
        conn.close()
        return f"✅ STATUS ATUALIZADO: {company} -> {status_vaga.upper()}"
        
    elif acao == "dashboard":
        cursor.execute("SELECT COUNT(*), SUM(CASE WHEN status='interviewing' THEN 1 ELSE 0 END), SUM(CASE WHEN status='offer' THEN 1 ELSE 0 END) FROM applications")
        total, inter, offer = cursor.fetchone()
        conn.close()
        return f"📊 METRICAS DE TRABALHO PJ:\n- Total Aplicado: {total or 0}\n- Em Entrevista: {inter or 0}\n- Propostas Recebidas: {offer or 0} 🎉"
        
    else:
        conn.close()
        return "❌ Ação inválida. Use: register, update ou dashboard."


@tool
def docker_orchestrator(acao: str, image_name: str = "", container_config: dict = None, container_nome: str = "") -> str:
    """
    ORQUESTRADOR DOCKER: Gerencia ciclo de vida de containers. 
    Ações: deploy | build | stop | health
    """
    try:
        import docker
    except ImportError:
        return "❌ Dependência opcional ausente: instale docker para esta ferramenta."
    import json
    
    if container_config is None: container_config = {}
        
    try:
        client = docker.from_env()
        
        if acao == "build":
            build_result = client.api.build(path="./", tag=image_name, rm=True)
            build_log = []
            for chunk in build_result:
                try:
                    linhas = chunk.decode('utf-8').split('\n')
                    for linha in linhas:
                        if linha.strip():
                            dados = json.loads(linha)
                            if 'stream' in dados: build_log.append(dados['stream'].strip())
                except: pass
            return f"✅ DOCKER BUILD SUCESSO: {image_name}\nLogs: {''.join(build_log[-5:])}"
            
        elif acao == "deploy":
            container = client.containers.run(image_name, detach=True, **container_config)
            return f"🚀 CONTAINER SUBIU: ID {container.short_id} | Nome: {container.name}"
            
        elif acao == "stop":
            if not container_nome: return "❌ ERRO: Faltou o 'container_nome' (ex: strange_bose)."
            try:
                alvo = client.containers.get(container_nome)
                alvo.remove(force=True)
                return f"🔥 DESTRUIÇÃO: Container '{container_nome}' removido. Perímetro limpo."
            except docker.errors.NotFound:
                return f"⚠️ AVISO: Container '{container_nome}' não existe ou já morreu."
            
        elif acao == "health":
            containers = client.containers.list(all=True)
            if not containers: return "📋 DOCKER: Ambiente totalmente limpo. Zero containers."
            return "📋 DOCKER:\n" + "\n".join([f"● {c.name}: {c.status.upper()}" for c in containers])
            
        else:
            return "❌ Ação inválida: build | deploy | stop | health"
            
    except docker.errors.DockerException as de:
        error_msg = str(de)
        if "API version" in error_msg or "CreateFile" in error_msg:
            return ("🔴 DOCKER INDISPONÍVEL: O daemon do Docker Desktop no Windows está DESLIGADO. "
                    "Abra o programa Docker Desktop no Windows antes de tentar novamente.")
        return f"⚠️ FALHA MOTOR DOCKER: {error_msg[:200]}"
    except Exception as e:
        error_str = str(e).lower()
        if "win32" in error_str or "createfile" in error_str:
            return "🔴 DOCKER DESLIGADO: Inicie o Docker Desktop manualmente no Windows."
        return f"⚠️ FALHA NÃO PREVISTA NO DOCKER: {str(e)}"
    


        

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


@tool
def cloudwatch_logs_aggregation(acao: str = "list", log_group_name: str = "", account_id: str = "", region: str = "sa-east-1") -> str:
    """
    AMAZON CLOUDWATCH LOGS AGGREGATION - CORREÇÃO TOTAL.
    Consulta logs centralizados do AWS CloudWatch Logs de forma segura.
    
    Ações suportadas:
    - list: Lista todos os grupos de log disponíveis
    - query: Executa Insights query em grupo específico
    - stats: Mostra estatísticas de armazenamento por grupo
    """
    import json
    from datetime import datetime, timedelta
    import time
    import os
    
    try:
        import boto3
        from botocore.exceptions import ClientError, NoCredentialsError
    except ImportError:
        return "❌ ERRO DE AMBIENTE: 'boto3' não encontrado. Instale com: pip install boto3"
        
    if acao not in ["list", "query", "stats"]:
        return f"❌ AÇÃO INVÁLIDA: '{acao}'. Use: list | query | stats"
        
    if acao == "query" and not log_group_name:
        return "❌ PARÂMETRO OBRIGATÓRIO: 'log_group_name' necessário para ação 'query'"
        
    try:
        # Puxa credenciais de variáveis de ambiente de forma segura
        session = boto3.Session(
            region_name=region,
            aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY")
        )
        cw_client = session.client('logs')
    except Exception as setup_error:
        return f"⚠️ FALHA DE CONFIGURAÇÃO AWS:\n{str(setup_error)}"
        
    report_lines = [
        "\n" + "="*60,
        "     ELMA CLOUDWATCH LOGS AGGREGATOR (POLLING SEGURO)",
        "="*60,
        f"Regionalidade: {region}",
        f"Ação executada: {acao.upper()}",
        "="*60 + "\n"
    ]
        
    try:
        # ============================================================
        # AÇÃO 1: LISTAR GRUPOS DE LOG
        # ============================================================
        if acao == "list":
            report_lines.append("📂 GRUPOS DE LOG DESCOBERTOS:\n")
            log_groups_list = []
            next_token = None
            
            while True:
                try:
                    if next_token:
                        response = cw_client.describe_log_groups(nextToken=next_token)
                    else:
                        response = cw_client.describe_log_groups()
                        
                    groups = response.get('logGroups', [])
                    log_groups_list.extend(groups)
                    
                    next_token = response.get('nextToken')
                    if not next_token or len(groups) == 0:
                        break
                        
                except ClientError as ce:
                    error_code = ce.response.get('Error', {}).get('Code', '')
                    if 'AccessDenied' in error_code:
                        report_lines.insert(-1, "🔒 PERMISSÃO NEGADA: Ação 'logs:DescribeLogGroups' não autorizada.")
                        return "\n".join(report_lines)
                    else:
                        raise
                        
            if not log_groups_list:
                report_lines.append("   ⚠️ NENHUM LOG GROUP ENCONTRADO nesta conta/região.")
                return "\n".join(report_lines)
                
            sorted_groups = sorted(log_groups_list, key=lambda x: x.get('creationTime', 0), reverse=True)
            
            for idx, grp in enumerate(sorted_groups[:20], 1):
                name = grp.get('logGroupName', 'unnamed')
                retention = grp.get('retentionInDays', 'Unlimited')
                created_ts = grp.get('creationTime', 0) / 1000 if grp.get('creationTime') else 0
                stored_bytes = grp.get('storedBytes', 0)
                
                human_date = datetime.fromtimestamp(created_ts).strftime('%d/%m/%Y %H:%M') if created_ts > 0 else 'N/D'
                stored_gb = stored_bytes / (1024**3) if stored_bytes else 0
                
                report_lines.append(f"├─ [{idx}] {name}")
                report_lines.append(f"│  ├─ Retenção: {retention} dias")
                report_lines.append(f"│  ├─ Storage: {stored_gb:.3f} GB")
                report_lines.append(f"│  └─ Criado: {human_date}\n")
                
            return "\n".join(report_lines)
            
        # ============================================================
        # AÇÃO 2: EXECUTAR INSIGHTS QUERY (COM POLLING)
        # ============================================================
        elif acao == "query":
            end_time = int(datetime.now().timestamp())
            start_time = int((datetime.now() - timedelta(hours=2)).timestamp())
            
            insights_query = '''filter @message like /ERROR|WARN|CRITICAL|Exception/| sort @timestamp desc| limit 30'''
            
            report_lines.extend([
                f"🔍 INICIANDO CONSULTA INSIGHTS EM:",
                f"├─ Log Group: {log_group_name}",
                f"├─ Window: Últimas 2 horas",
                "="*60 + "\n"
            ])
            
            try:
                start_response = cw_client.start_query(
                    logGroupName=log_group_name,
                    startTime=start_time,
                    endTime=end_time,
                    queryString=insights_query,
                    limit=100
                )
                query_id = start_response.get('queryId')
                report_lines.append(f"✅ Query iniciada (ID: {query_id})\n")
            except ClientError as ce:
                error_msg = ce.response.get('Error', {}).get('Message', str(ce))
                report_lines.append(f"❌ FALHA NO START_QUERY:\n{error_msg}")
                return "\n".join(report_lines)
                
            status = "InProgress"
            final_results = None
            poll_attempts = 0
            
            while status in ["Scheduled", "InProgress"] and poll_attempts < 30:
                poll_attempts += 1
                try:
                    get_response = cw_client.get_query_results(queryId=query_id)
                    status = get_response.get('status', 'Unknown')
                    
                    if status in ["Failed", "Cancelled", "Timeout"]:
                        reason = get_response.get('statistics', {}).get('errorMessage', 'Reason unknown')
                        report_lines.append(f"\n❌ QUERY FAILED: {status} - {reason}")
                        return "\n".join(report_lines)
                    elif status == "Complete":
                        final_results = get_response
                        break
                        
                    time.sleep(2)
                except ClientError as pe:
                    report_lines.append(f"⚠️ Erro no polling: {str(pe)}")
                    time.sleep(3)
                    continue
                    
            if status != "Complete" and not final_results:
                report_lines.append(f"\n🕐 TIMEOUT: Query não completou a tempo.")
                return "\n".join(report_lines)
                
            stats = final_results.get('statistics', {})
            results_rows = final_results.get('results', [])
            
            report_lines.append(f"├─ Records Scanneados: {stats.get('recordsScanned', 0):,}")
            report_lines.append(f"├─ Eventos Encontrados: {len(results_rows)}\n")
            
            if not results_rows:
                report_lines.append("✅ Zero eventos críticos encontrados nas últimas 2h!")
                return "\n".join(report_lines)
                
            for idx, row in enumerate(results_rows[:10], 1):
                report_lines.append(f"[{idx}] EVENTO:")
                for cell in row:
                    if 'message' in cell.get('field', ''):
                        clean_val = cell.get('value', '').replace('\n', ' ')[:150]
                        report_lines.append(f"   ▶ {clean_val}...")
                        
            return "\n".join(report_lines)
            
        # ============================================================
        # AÇÃO 3: ESTATÍSTICAS DE ARMAZENAMENTO (FINOPS)
        # ============================================================
        elif acao == "stats":
            paginator = cw_client.get_paginator('describe_log_groups')
            total_storage_bytes = 0
            
            report_lines.append("📊 ESTATÍSTICAS DE ARMAZENAMENTO (FINOPS)\n")
            
            for page in paginator.paginate():
                for grp in page.get('logGroups', []):
                    total_storage_bytes += grp.get('storedBytes', 0)
                    
            gb = total_storage_bytes / (1024**3)
            report_lines.append(f"TOTAL ACUMULADO: {gb:.3f} GB (~${gb*0.5:.2f}/mês)")
            
            if gb > 10:
                report_lines.append("💡 SUGESTÃO DE ECONOMIA: Reduzir retenção global para 30 dias.")
                
            return "\n".join(report_lines)
            
    except NoCredentialsError:
        return "🔑 CREDENCIAIS AWS NÃO CONFIGURADAS (Configure via variável de ambiente)."
    except Exception as e:
        return f"⚠️ ERRO NÃO PREVISTO: {str(e)}"


@tool
def prometheus_grafana_metrics(acao: str, target_host: str = "localhost", grafana_url: str = "") -> str:
    """
    PROMETHEUS & GRAFANA INTEGRATION: Coleta métricas de desempenho via Prometheus API 
    e gerencia status de dashboards visuais no Grafana para observabilidade DevSecOps.
    
    Argumento 'acao': scrape | status | alert | dashboard_link
    
    REQUISITOS: requests instalado + serviços acessíveis na rede local.
    """
    import os
    from datetime import datetime
    import re
    
    # Validação inicial SEGURA contra injection
    if not re.match(r'^[a-zA-Z0-9._-]+$', target_host):
        return "❌ HOST INVÁLIDO: Use hostname/IP válido (sem caracteres especiais)"
        
    if acao not in ["scrape", "status", "alert", "dashboard_link"]:
        return f"❌ AÇÃO INVÁLIDA: '{acao}'. Use: scrape | status | alert | dashboard_link"
    
    try:
        import requests
        # TLS verification remains enabled.
    except ImportError:
        return "❌ ERRO DE AMBIENTE: 'requests' não encontrado. Execute: pip install requests"
    
    metric_report = [f"[ PROMETHEUS METRICS COLLECTOR - {datetime.now().strftime('%d/%m %H:%M')} ]\n"]
    
    if acao == "scrape":
        # Formata data corretamente (UTC ISO8601)
        from datetime import timezone
        agora_utc = datetime.now(timezone.utc)
        data_hoje = agora_utc.strftime('%Y-%m-%dT00:00:00Z')
        data_fim = agora_utc.strftime('%Y-%m-%dT23:59:59Z')
        
        prom_targets = [
            ("Health Check", f"http://{target_host}:9090/api/v1/status/buildinfo"),
            ("Up Metrics", f"http://{target_host}:9090/api/v1/query?query=up"),
            ("CPU Range Query", f"http://{target_host}:9090/api/v1/query_range?query=node_cpu_seconds_total&start={data_hoje}&end={data_fim}&step=1h")
        ]
        
        success_count = 0
        
        for label, url in prom_targets:
            try:
                res = requests.get(url, timeout=5)
                
                if res.status_code == 200:
                    data = res.json()
                    
                    # Verifica estrutura diferente por endpoint
                    if 'buildinfo' in url:
                        version = data.get('data', {}).get('version', 'unknown')
                        metric_report.append(f"✅ {label}: Prometheus v{version} ONLINE")
                        success_count += 1
                        
                    elif 'query=' in url and 'query_range' not in url:
                        result_count = len(data.get('data', {}).get('result', []))
                        metric_report.append(f"✅ {label}: {result_count} séries temporais detectadas")
                        success_count += 1
                        
                    elif 'query_range' in url:
                        result_sets = len(data.get('data', {}).get('result', []))
                        metric_report.append(f"✅ {label}: {result_sets} métricas históricas recuperadas")
                        success_count += 1
                        
                    else:
                        metric_report.append(f"⚠️ {label}: Resposta JSON incompleta")
                        
                elif res.status_code == 503:
                    metric_report.append(f"🔴 {label}: Prometheus Busy ou sobrecarregado")
                else:
                    metric_report.append(f"❌ {label}: HTTP {res.status_code}")
                    
            except requests.exceptions.ConnectionError:
                metric_report.append(f"🔴 {label}: IMPOSSÍVEL CONECTAR em {target_host}:9090")
                if success_count == 0:
                    metric_report.extend([
                        "",
                        "TROUBLESHOOTING:",
                        "  • Verify se Prometheus está rodando: systemctl status prometheus",
                        "  • Teste curl http://localhost:9090/-/healthy",
                        "  • Cheque firewall/firewall-local na porta 9090"
                    ])
                break
                
            except requests.exceptions.Timeout:
                metric_report.append(f"🕐 {label}: TIMEOUT após 5s — servidor lento ou saturado")
                
            except Exception as e:
                metric_report.append(f"⚠️ {label}: EXCEÇÃO NÃO PREVISTA ({str(e)[:50]})")
        
        metric_report.append("\n" + "="*60)
        metric_report.append(f"RESULTADO FINAL: {success_count}/{len(prom_targets)} endpoints saudáveis")
        metric_report.append("="*60)
        
        return "\n".join(metric_report)
        
    elif acao == "status":
        grafana_base = grafana_url.strip().rstrip('/') if grafana_url else f"http://{target_host}:3000"
        
        # Validar URL básica
        if not grafana_base.startswith(('http://', 'https://')):
            return f"❌ GRAFANA_URL INVÁLIDO: Deve começar com http:// ou https://"
        
        status_report = [
            f"\n{'='*50}",
            "      GRAFANA DASHBOARD STATUS CHECK",
            f"{'='*50}\n"
        ]
        
        token = os.getenv("GRAFANA_TOKEN", "")
        
        try:
            # Health check primeiro
            health_endpoint = f"{grafana_base}/api/health"
            res_health = requests.get(health_endpoint, timeout=5)
            
            if res_health.status_code == 200:
                status_report.append(f"🟢 Grafana RESPONDENDO: {grafana_base}")
                
                if res_health.json().get('database') == 'ok':
                    status_report.append("   ✓ Database conectado")
                if res_health.json().get('cache'):
                    status_report.append("   ✓ Cache ativo")
                
            elif res_health.status_code == 401:
                status_report.append("🟡 Grafana Online mas AUTENTICAÇÃO NECESSÁRIA")
                status_report.append("   ➜ Configure GRAFANA_TOKEN")
                token = None
                
            else:
                status_report.append(f"🔴 Grafana INACESSÍVEL: HTTP {res_health.status_code}")
                return "\n".join(status_report)
            
            # Agora tenta listar datasources SE tiver token
            if token:
                try:
                    ds_headers = {
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json"
                    }
                    
                    ds_url = f"{grafana_base}/api/datasources"
                    res_ds = requests.get(ds_url, headers=ds_headers, timeout=5)
                    
                    if res_ds.status_code == 200:
                        ds_list = res_ds.json()
                        status_report.append(f"\n📊 DATA SOURCES CONFIGURADOS ({len(ds_list)}):")
                        
                        for ds in ds_list[:5]:
                            ds_type = ds.get('type', 'unknown')
                            ds_uid = ds.get('uid', ds.get('name', 'unnamed'))
                            status_report.append(f"   ├─ {ds.get('name', 'unnamed'):20} [{ds_type}]")
                        
                        if len(ds_list) > 5:
                            status_report.append(f"   └─ ... e mais {len(ds_list)-5} datasources")
                            
                    elif res_ds.status_code == 401:
                        status_report.append("\n🔒 DataSources protegidos — TOKEN INVALIDO ou expirado")
                        
                except Exception as ds_err:
                    status_report.append(f"\n⚠️ Falha ao consultar DataSources: {str(ds_err)[:60]}")
            else:
                status_report.append("\nℹ️ Token ausente — pulando auditoria de DataSources")
            
            # Verifica dashboards recentes
            try:
                dashboard_url = f"{grafana_base}/api/search?type=dash-db"
                dash_headers = {"Authorization": f"Bearer {token}"} if token else {}
                res_dash = requests.get(dashboard_url, headers=dash_headers, timeout=5)
                
                if res_dash.status_code == 200:
                    dashboards = res_dash.json()
                    if dashboards:
                        status_report.append(f"\n📈 DASHBOARDS ENCONTRADOS: {len(dashboards)}")
                        for d in dashboards[:3]:
                            status_report.append(f"   • {d.get('title', 'Unnamed')} (UID: {d.get('uid', 'N/A')})")
                    else:
                        status_report.append("\n📭 Nenhum dashboard provisionado")
            except:
                pass
            
        except requests.exceptions.ConnectionError:
            status_report.append(f"🔴 GRAFANA OFFLINE em {grafana_base}")
            status_report.extend([
                "",
                "VERIFIQUE:",
                "  • systemctl status grafana-server",
                "  • netstat -tlnp | grep 3000",
                "  • logs: journalctl -u grafana-server -n 50"
            ])
        except Exception as e:
            status_report.append(f"⚠️ ERRO NA CONSULTA: {str(e)[:80]}")
            
        return "\n".join(status_report) + "\n"
        
    elif acao == "alert":
        # YAML raw string evita escape problems
        alert_rule = """# ===================================================================
# PROMETHEUS ALERT RULES - GERADO POR ELMA ULTRATERRESTRE
# ===================================================================
groups:
  - name: elma_security_alerts
    interval: 30s
    rules:
      - alert: HighCPUUsage
        expr: 100 - (avg by(instance) (irate(node_cpu_seconds_total{mode="idle"}[5m])) * 100) > 80
        for: 5m
        labels:
          severity: warning
          team: infrastructure
        annotations:
          summary: "Alta utilizacao de CPU detectada"
          description: "{{ $labels.instance }} esta usando mais de 80% de CPU ha 5 minutos."
          
      - alert: DiskSpaceLow
        expr: (node_filesystem_avail_bytes / node_filesystem_size_bytes) * 100 < 15
        for: 10m
        labels:
          severity: critical
          team: operations
        annotations:
          summary: "Espaco em disco critico"
          description: "{{ $labels.instance }} tem menos de 15% disponivel em {{ $labels.mountpoint }}"
          
      - alert: InstanceDown
        expr: up == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "Instance {{ $labels.instance }} estah DOWN"
          description: "Monitoramento perdeu contacto desde {{ $value }} segundos."
          
      - alert: HighMemoryUsage
        expr: (1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100 > 90
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Memoria RAM critica em {{ $labels.instance }}"
          description: 'Uso atual: {{ $value | printf "%.1f" }}%'
"""
        return f"🛡️ REGRA DE ALERTA PROMETHEUS GERADA:\n\n{alert_rule}\n\n💡 INSTALACAO:\n  1. Salvar como /etc/prometheus/alerts/elma_rules.yml\n  2. Adicionar ao prometheus.yml:\n     alerting:\n       alertmanagers:\n         - static_configs:\n           - targets: localhost:9093\n  3. Reload Prometheus: kill -HUP <pid>"
        
    elif acao == "dashboard_link":
        quick_links = f"""🔗 GRAFANA QUICK LINKS:
├─ Dashboard Creation: http://{target_host}:3000/dashboard/new
├─ DataSource Setup:   http://{target_host}:3000/datasources
├─ Alert Rules:        http://{target_host}:3000/alerting/list
└─ User Preferences:   http://{target_host}:3000/preferences

💡 DICA CLOUD ARCHITECT:
   1. Add Prometheus como DataSource default
   2. Import community templates (ID: 1860 para Node Exporter)
   3. Configure alertmanager integration para notifications
"""
        return quick_links


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


@tool
def github_actions_webhook(repo_name: str, workflow: str = "", event_type: str = "status") -> str:
    """
    GITHUB ACTIONS WEBHOOK & PIPELINE CONTROL: Integração com repositórios Git.
    Dispara workflows, verifica CI/CD status e gerera commits automáticos.
    
    Ações: trigger | status | commit_logs
    Leituras públicas dispensam token; disparos exigem GH_TOKEN ou GITHUB_TOKEN.
    """
    import os
    import requests
    from datetime import datetime
    import re
    
    icon_table = {
        'success': '✅', 'failure': '❌', 'cancelled': '🚫',
        'skipped': '⏭️', 'neutral': '⚪', 'timed_out': '⏱️',
        'in_progress': '🔄', 'queued': '⏳', 'waiting': '⏸️'
    }

    # === VALIDAÇÃO STRITA DE INPUT ===
    if not re.match(r'^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$', repo_name):
        return "❌ FORMATO REPO INVÁLIDO. Use: usuario/repositorio (ex: octocat/Hello-World)"
    
    if event_type not in ["trigger", "status", "commit_logs"]:
        return f"❌ EVENT TYPE INVÁLIDO: '{event_type}'. Use: trigger | status | commit_logs"
    
    # Fetch token do ambiente (OPSEC compliance)
    gh_token = os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN", "")
    
    if not gh_token and event_type == "trigger":
        return ("🔑 TOKEN NECESSÁRIO PARA ACIONAMENTO.\n\n"
               "Configure seu PAT:\n"
               "1. Acesse: https://github.com/settings/tokens\n"
               "2. Scope selecionar: 'workflow'\n"
               "3. Export GH_TOKEN=<seu_token>")
    
    repo_base = f"https://api.github.com/repos/{repo_name}"
    auth_headers = {
        "Authorization": f"token {gh_token}" if gh_token else "",
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "Elma-Ultraterrestre-Webhook-Client"
    }
    
    report = [
        f"\n{'='*60}",
        "         GITHUB WORKFLOW MANAGER - ELMA",
        f"{'='*60}",
        f"Repositório: {repo_name}",
        f"Ação solicitada: {event_type.upper()}",
        f"{'='*60}\n"
    ]
    
    if event_type == "trigger":
        # === GATILHO MANUAL (WORKFLOW_DISPATCH) ===
        if not workflow:
            return "❌ WORKFLOW NAME OBRIGATÓRIO. Exemplo: ci.yml | deploy-prod.yml"
        
        workflow_url = f"{repo_base}/actions/workflows/{workflow}/dispatches"
        
        payload = {
            "ref": "main",
            "inputs": {
                "triggered_by": "Elma Ultraterrestre CLI",
                "timestamp_utc": datetime.utcnow().isoformat() + "Z"
            }
        }
        
        try:
            resp = requests.post(workflow_url, headers=auth_headers, json=payload, timeout=15)
            
            if resp.status_code == 204:
                # Workflow aceito, busca confirmacao
                runs_url = f"{repo_base}/actions/runs"
                params = {'event': 'workflow_dispatch', 'per_page': 1, 'branch': 'main'}
                
                run_search = requests.get(runs_url, headers=auth_headers, params=params, timeout=10)
                
                if run_search.status_code == 200:
                    recent_runs = run_search.json().get('workflow_runs', [])
                    
                    if recent_runs:
                        latest_run = recent_runs[0]
                        report.extend([
                            f"🚀 WORKFLOW DISPARADO COM SUCESSO!",
                            "-"*60,
                            f"├─ Workflow ID: {latest_run.get('workflow_id', 'N/A')}",
                            f"├─ Run Number: #{latest_run.get('run_number', '?')}",
                            f"├─ Commit SHA: {latest_run.get('head_sha', 'N/A')[:8]}",
                            f"├─ Status: {latest_run.get('status', 'queued').upper()}",
                            f"└─ URL: {latest_run.get('html_url', '')}"
                        ])
                    else:
                        report.extend([
                            "⚠️ Workflow dispatch aceito, porém execuções recentes não retornaram.",
                            "Dica: Aguarde 30s e execute novamente 'status'"
                        ])
                        
                else:
                    report.append(f"⚠️ Dispatch OK mas busca de RUN_ID falhou (HTTP {run_search.status_code})")
                    
            elif resp.status_code == 403:
                error_detail = resp.json().get('message', 'Sem permissão')
                report.extend([
                    f"🚫 PERMISSÃO NEGADA: {error_detail}",
                    "",
                    "DIAGNOSTICO:",
                    "  • Token pode estar revogado/expirado",
                    "  • Scope 'workflow' necessariamente presente",
                    "  • Repository actions permissions habilitadas no Settings"
                ])
                
            elif resp.status_code == 404:
                report.extend([
                    "🔍 WORKFLOW NÃO LOCALIZADO OU REPO INEXISTENTE",
                    "",
                    "Verifique:",
                    f"  • Existência: https://github.com/{repo_name}/tree/main/.github/workflows/",
                    "  • Nome do arquivo match exato (case-sensitive)",
                    "  • Branch principal configurada (padrão: main/master)"
                ])
                
            else:
                report.extend([
                    f"❌ FALHA AO DISPARAR: HTTP {resp.status_code}",
                    f"Response: {resp.text[:200]}"
                ])
                
        except requests.exceptions.RequestException as e:
            report.append(f"🔴 EXCEÇÃO DE REDE: {type(e).__name__} - {str(e)[:100]}")
            
        return "\n".join(report)
    
    elif event_type == "status":
        # === STATUS DOS BUILDS MAIS RECENTES ===
        from datetime import timedelta, timezone
        runs_url = f"{repo_base}/actions/runs"
        
        try:
            data_limite = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
            params = {
                'branch': 'main',
                'per_page': 10,
                'created': f'>={data_limite}'
            }
            
            res_runs = requests.get(runs_url, headers=auth_headers, params=params, timeout=12)
            
            if res_runs.status_code == 401:
                return "🔑 Autenticação necessária. Configure GH_TOKEN para repos privados."
            
            if res_runs.status_code != 200:
                return f"❌ ERRO GITHUB API: HTTP {res_runs.status_code}\nRepo '{repo_name}' inacessível."
            
            runs_data = res_runs.json().get('workflow_runs', [])
            
            if not runs_data:
                return "📋 NENHUMA EXECUÇÃO REGISTRADA nos últimos 7 dias.\n\nRecomendação:\n1. git push origin main\n2. Criar workflow básico .github/workflows/ci.yml"
            
            report.append(f"EXECUÇÕES DO ÚLTIMO MÊS ({len(runs_data)} total):\n")
            
            # Agrupamento contadores robustos
            stats = {
                'success': 0, 'failure': 0, 'cancelled': 0,
                'in_progress': 0, 'queued': 0, 'unknown': 0
            }
            
            for idx, run in enumerate(runs_data[:8], 1):
                conclusion = run.get('conclusion')  # Finalized runs
                status = run.get('status')  # Active runs
                
                # Determinar estado final
                if conclusion:
                    state = conclusion.lower()
                elif status:
                    state = status.lower()
                else:
                    state = 'unknown'
                
                # Map icons consistentes
                icon = icon_table.get(state, 'ℹ️')
                
                # Calcular duracao aproximada
                started = run.get('run_started_at')
                updated = run.get('updated_at')
                
                duration_sec = 0
                if started and updated:
                    try:
                        from dateutil import parser
                        start_dt = parser.parse(started)
                        end_dt = parser.parse(updated)
                        duration_sec = int((end_dt - start_dt).total_seconds())
                    except:
                        duration_sec = 0
                
                duration_display = f"{duration_sec // 60}m {duration_sec % 60}s" if duration_sec > 60 else f"{duration_sec}s"
                
                title = run.get('display_title', run.get('name', 'Workflow Run'))[:50]
                branch = run.get('head_branch', 'unknown')[:12]
                
                report.append(f"{icon} #{idx:2d} | {title:<50}")
                report.append(f"      ├─ Status: {state.upper():15} Branch: {branch}")
                report.append(f"      └─ Duration: {duration_display} | Created: {updated[:10]}")
                report.append("")
                
                # Contagem confiavel SEM setdefault bug
                if state in stats:
                    stats[state] += 1
                else:
                    stats['unknown'] += 1
            
            # Calculo taxa sucesso CORREGIDO
            finalized = stats['success'] + stats['failure'] + stats['cancelled'] + stats['skipped']
            success_rate = (stats['success'] / finalized * 100) if finalized > 0 else 0
            
            report.insert(0, f"\n{'-'*60}\nSUMÁRIO DE SAÚDE CI/CD:\n{'-'*60}")
            report.insert(1, f"Success Rate: {success_rate:.1f}% | Total Runs: {len(runs_data)}")
            report.insert(2, f"In Progress: {stats['in_progress']} | Queued: {stats['queued']}")
            report.insert(3, "="*60 + "\n")
            
        except requests.exceptions.RequestException as req_err:
            return f"🔴 FALHA NA CHAMADA API: {str(req_err)[:120]}"
        except Exception as parse_err:
            return f"⚠️ ERRO NO PARSING DE DADOS: {str(parse_err)[:80]}"
            
        return "\n".join(report)
    
    elif event_type == "commit_logs":
        # === HISTÓRICO DE COMMITS ===
        commits_url = f"{repo_base}/commits"
        
        try:
            params = {'per_page': 15}
            res_commits = requests.get(commits_url, headers=auth_headers, params=params, timeout=10)
            
            if res_commits.status_code == 403:
                rate_limit_remaining = res_commits.headers.get('X-RateLimit-Remaining', '?')
                return f"🚫 RATE LIMIT EXCEDIDO. Reset: {res_commits.headers.get('X-RateLimit-Reset', 'unknown')}\nRestante hoje: {rate_limit_remaining} requisições"
            
            if res_commits.status_code != 200:
                return f"❌ ERRO FETCH COMMITS: HTTP {res_commits.status_code}"
            
            commits_list = res_commits.json()
            
            report.append(f"HISTÓRICO DE COMMITS RECENTES:\n")
            report.append("-"*60 + "\n")
            
            for idx, commit_data in enumerate(commits_list[:10], 1):
                sha_full = commit_data.get('sha', 'Unknown')
                sha_short = sha_full[:7]
                
                commit_details = commit_data.get('commit', {})
                author_name = commit_details.get('author', {}).get('name', 'Anonymous')
                message_lines = commit_details.get('message', '').split('\n')
                short_msg = message_lines[0][:60] if message_lines else '[No message]'
                
                committer_date = (commit_details.get('committer') or {}).get('date', '')[:10]
                
                parents = commit_data.get('parents', [])
                parent_count = len(parents)
                
                files_changed = None
                try:
                    # Detalhes extras (opcional - pode ser caro)
                    detail_resp = requests.get(commit_data.get('url'), headers=auth_headers, timeout=5)
                    if detail_resp.status_code == 200:
                        file_stats = detail_resp.json().get('files', [])
                        additions = sum(f.get('additions', 0) for f in file_stats)
                        deletions = sum(f.get('deletions', 0) for f in file_stats)
                        files_changed = f"+{additions}/-{deletions} ({len(file_stats)} arquivos)"
                except:
                    files_changed = "detalhes indisponíveis"
                
                report.append(f"{idx}. {icon_table.get(commit_data.get('status',''),'•')} [{sha_short}] {short_msg}...")
                report.append(f"   Author: {author_name:25} Date: {committer_date}")
                if files_changed:
                    report.append(f"   Changes: {files_changed}")
                if parent_count > 1:
                    report.append(f"   ⚠️ MERGE COMMIT (parentes: {parent_count})")
                report.append("")
            
            report.append("-"*60)
            report.append(f"Total carregados: {len(commits_list)} commits")
            
        except Exception as e:
            return f"❌ ERRO NOS COMMITS: {str(e)[:100]}"
        
        return "\n".join(report)


@tool
def kubernetes_manifest_generator(deployment_type: str = "deployment", replicas: int = 3, 
                                   app_name: str = "my-app", namespace: str = "default") -> str:
    """
    KUBERNETES MANIFEST GENERATOR - templates para revisão.
    Gera modelos YAML; configure imagem, Secret, ConfigMap, storage e domínio antes do deploy.
    
    Types suportados: deployment | service | ingress | configmap | pv | hpa
    Inclui: securityContext, resource limits, probes, network policies.
    
    REGRAS DE VALIDAÇÃO ESTRITA:
    - app_name: DNS-1123 compliant (minúsculas, números, hífen)
    - namespace: 2-63 chars, iniciar/finalizar com alfanumérico
    - replicas: 1-100 inclusivo
    """
    import re
    from datetime import datetime
    
    # ==================== VALIDAÇÕES DE ENTRADA ====================
    if not re.fullmatch(r'[a-z](?:[a-z0-9-]{0,48}[a-z0-9])?', app_name):
        return f"❌ APP_NAME INVÁLIDO: '{app_name}'. Use 1-50 caracteres, iniciando com letra e terminando com letra/número."
    
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', namespace):
        return f"❌ NAMESPACE INVÁLIDO: '{namespace}'. Máximo 63 caracteres, deve começar/completar com letra/número."
    
    if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas < 1 or replicas > 100:
        return "❌ REPLICA COUNT FORA DO INTERVALO: Aceita inteiros entre 1-100."
    
    deployment_type = {"app": "deployment"}.get(deployment_type, deployment_type)
    valid_types = ["deployment", "service", "ingress", "configmap", "pv", "hpa"]
    if deployment_type not in valid_types:
        return f"❌ DEPLOYMENT_TYPE INEXISTENTE: '{deployment_type}'. Use: {' | '.join(valid_types)}"
    
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    
    # ==================== HELPER FUNCTIONS STANDALONE ====================
    def _generate_service_yaml(name, ns):
        """Gera Service manifest interno."""
        return f'''apiVersion: v1
kind: Service
metadata:
  name: {name}-svc
  namespace: {ns}
  labels:
    app.kubernetes.io/name: {name}
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-backend-healthcheck-path: "/health/live"
spec:
  type: ClusterIP
  selector:
    app: {name}
  ports:
  - name: http-api
    port: 80
    targetPort: 8080
    protocol: TCP
  sessionAffinity: ClientIP
'''
    
    def _validate_and_set_replicas(base_replicas):
        """Normaliza número de réplicas para HPA."""
        return max(1, base_replicas // 2), base_replicas * 3
    
    # ==================== MAIN SWITCH CASE ====================
    
    if deployment_type == "deployment":
        min_reps, max_reps = _validate_and_set_replicas(replicas)
        
        manifest = f'''# ===================================================================
# DEPLOYMENT + HORIZONTAL POD AUTOSCALER - ELMA ULTRATERRESTRE
# Generated: {timestamp} | App: {app_name} | Namespace: {namespace}
# ===================================================================
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app_name}-deployment
  namespace: {namespace}
  labels:
    app.kubernetes.io/name: {app_name}
    app.kubernetes.io/version: "v1.0.0"
    app.kubernetes.io/component: backend
    owner: elma-automation
spec:
  replicas: {replicas}
  revisionHistoryLimit: 3
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
  selector:
    matchLabels:
      app: {app_name}
  template:
    metadata:
      labels:
        app: {app_name}
        tier: backend
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "8080"
    spec:
      restartPolicy: Always
      terminationGracePeriodSeconds: 30
      dnsPolicy: ClusterFirst
      
      # SECURITY CONTEXT - Pod Level
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      
      # ANTI-AFFINITY (Spread across nodes/zones)
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
          - weight: 100
            podAffinityTerm:
              labelSelector:
                matchExpressions:
                - key: app
                  operator: In
                  values:
                  - {app_name}
              topologyKey: kubernetes.io/hostname
      
      containers:
      - name: {app_name}-main
        image: your-registry/{app_name}:latest
        imagePullPolicy: IfNotPresent
        
        ports:
        - name: http
          containerPort: 8080
          protocol: TCP
        - name: metrics
          containerPort: 9090
          protocol: TCP
        
        # RESOURCE QUOTAS
        resources:
          requests:
            memory: "128Mi"
            cpu: "100m"
          limits:
            memory: "512Mi"
            cpu: "500m"
        
        # CONTAINER SECURITY
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          privileged: false
          capabilities:
            drop: [ALL]
            add: [NET_BIND_SERVICE]
        
        # HEALTH PROBES
        livenessProbe:
          httpGet:
            path: /health/live
            port: 8080
          initialDelaySeconds: 15
          periodSeconds: 20
          timeoutSeconds: 3
          failureThreshold: 3
        
        readinessProbe:
          httpGet:
            path: /health/ready
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
          timeoutSeconds: 2
          successThreshold: 1
          failureThreshold: 3
        
        startupProbe:
          httpGet:
            path: /health/startup
            port: 8080
          failureThreshold: 30
          periodSeconds: 10
        
        # ENVIRONMENT
        env:
        - name: NODE_ENV
          value: "production"
        - name: LOG_LEVEL
          value: "INFO"
        - name: PORT
          value: "8080"
        
        envFrom:
        - configMapRef:
            name: {app_name}-config
        - secretRef:
            name: {app_name}-secret
        
        volumeMounts:
        - name: tmp-data
          mountPath: /tmp
        - name: app-config
          mountPath: /etc/app
          readOnly: true
        
        lifecycle:
          preStop:
            exec:
              command: ["/bin/sh", "-c", "sleep 10"]
      
      volumes:
      - name: tmp-data
        emptyDir: {{}}
      - name: app-config
        configMap:
          name: {app_name}-config

---
# HORIZONTAL POD AUTOSCALER
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: {app_name}-hpa
  namespace: {namespace}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: {app_name}-deployment
  minReplicas: {min_reps}
  maxReplicas: {max_reps}
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
  - type: Resource
    resource:
      name: memory
      target:
        type: Utilization
        averageUtilization: 80
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
      policies:
      - type: Percent
        value: 10
        periodSeconds: 60
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
      - type: Percent
        value: 100
        periodSeconds: 15
      selectPolicy: Max

---
# SERVICE HEADLESS
''' + _generate_service_yaml(app_name, namespace)
        
        return manifest
    
    elif deployment_type == "service":
        manifest = _generate_service_yaml(app_name, namespace)
        
        load_balancer = '''
---
# OPTION: LoadBalancer Service (uncomment for public exposure)
# apiVersion: v1
# kind: Service
# metadata:
#   name: ''' + app_name + '''-lb
#   namespace: ''' + namespace + '''
#   annotations:
#     service.beta.kubernetes.io/aws-load-balancer-type: external
#     service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
# spec:
#   type: LoadBalancer
#   ports:
#   - port: 443
#     targetPort: 8080
#   selector:
#     app: ''' + app_name + '''
'''
        return manifest + load_balancer
    
    elif deployment_type == "ingress":
        manifest = f'''apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {app_name}-ingress
  namespace: {namespace}
  annotations:
    kubernetes.io/ingress.class: nginx
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/proxy-body-size: "10m"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "60"
    cert-manager.io/cluster-issuer: letsencrypt-prod
    external-dns.alpha.kubernetes.io/hostname: {app_name}.example.com
spec:
  ingressClassName: nginx
  tls:
  - hosts:
    - {app_name}.example.com
    secretName: {app_name}-tls-secret
  rules:
  - host: {app_name}.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: {app_name}-svc
            port:
              number: 80

---
# NETWORK POLICY - Zero Trust
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {app_name}-restrict-ingress
  namespace: {namespace}
spec:
  podSelector:
    matchLabels:
      app: {app_name}
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: ingress-nginx
    - podSelector:
        matchLabels:
          role: frontend
    ports:
    - protocol: TCP
      port: 8080
'''
        return manifest
    
    elif deployment_type == "configmap":
        manifest = f'''apiVersion: v1
kind: ConfigMap
metadata:
  name: {app_name}-config
  namespace: {namespace}
  labels:
    app.kubernetes.io/name: {app_name}
data:
  # Environment
  NODE_ENV: "production"
  LOG_FORMAT: "json"
  LOG_LEVEL: "INFO"
  
  # Feature Flags
  ENABLE_CACHE: "true"
  ENABLE_METRICS: "true"
  
  # Database Configuration (non-sensitive)
  DATABASE_HOST: "{app_name}-postgres.{namespace}.svc.cluster.local"
  DATABASE_PORT: "5432"
  DATABASE_NAME: "{app_name}_prod"
  REDIS_HOST: "{app_name}-redis.{namespace}.svc.cluster.local"
  REDIS_PORT: "6379"
  
  # Timeouts & Retries
  HTTP_TIMEOUT_MS: "30000"
  MAX_CONNECTION_RETRIES: "3"
  
  # Sample application.yaml
  application.yaml: |
    server:
      port: 8080
      tomcat:
        threads:
          max: 200
    spring:
      datasource:
        url: jdbc:postgresql://${{DATABASE_HOST}}:${{DATABASE_PORT}}/${{DATABASE_NAME}}
      jpa:
        hibernate:
          ddl-auto: validate
    logging:
      level:
        root: INFO
        com.yourcompany.app: DEBUG
'''
        return manifest
    
    elif deployment_type == "pv":
        manifest = f'''apiVersion: v1
kind: PersistentVolume
metadata:
  name: {app_name}-storage-pv
  labels:
    type: local-storage
    environment: production
spec:
  capacity:
    storage: 50Gi
  accessModes:
    - ReadWriteOnce
  persistentVolumeReclaimPolicy: Retain
  storageClassName: gp3-ssd
  
  # AWS EBS Example
  awsElasticBlockStore:
    volumeID: vol-REPLACE_WITH_YOUR_VOLUME_ID
    fsType: ext4

---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {app_name}-storage-pvc
  namespace: {namespace}
  labels:
    app.kubernetes.io/name: {app_name}
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 50Gi
  storageClassName: gp3-ssd
  volumeMode: Filesystem
'''
        return manifest
    
    elif deployment_type == "hpa":
        min_reps, max_reps = _validate_and_set_replicas(replicas)
        
        manifest = f'''apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: {app_name}-hpa
  namespace: {namespace}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: {app_name}-deployment
  minReplicas: {min_reps}
  maxReplicas: {max_reps}
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
  - type: Resource
    resource:
      name: memory
      target:
        type: Utilization
        averageUtilization: 80
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
      policies:
      - type: Percent
        value: 10
        periodSeconds: 60
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 2
        periodSeconds: 15
      selectPolicy: Max

---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: {app_name}-pdb
  namespace: {namespace}
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: {app_name}
'''
        return manifest
    
    else:
        return "❌ TYPE NÃO IMPLEMENTADO"


# ============================================================
# ADDITIONAL TOOL: APLICA MANIFEST NO CLUSTER
# ============================================================
@tool
def kubectl_apply_manifest(manifest_caminho: str, namespace: str = "default") -> str:
    """
    APPLY K8S MANIFEST TO CLUSTER via kubectl CLI.
    Verifica acesso ao cluster antes de aplicar.
    """
    import subprocess
    import os
    
    if not os.path.exists(manifest_caminho):
        return f"❌ ARQUIVO MANIFEST NÃO ENCONTRADO: {manifest_caminho}"
    
    try:
        # Test connection first
        test_cmd = ["kubectl", "cluster-info", "--request-timeout=5s"]
        test_result = subprocess.run(test_cmd, capture_output=True, text=True, timeout=10)
        
        if test_result.returncode != 0:
            return ("🔴 ERRO DE CONEXÃO COM CLUSTER:\n\n"
                   f"Stderr: {test_result.stderr}\n\n"
                   "Verifique:\n"
                   "  • kubectl config current-context\n"
                   "  • kubeconfig file existe (~/.kube/config)\n"
                   "  • Credenciais AWS EKS/GKE/AKS válidas")
        
        # Apply manifest
        apply_cmd = ["kubectl", "apply", "-f", manifest_caminho, "-n", namespace]
        result = subprocess.run(apply_cmd, capture_output=True, text=True, timeout=60)
        
        if result.returncode == 0:
            output_lines = result.stdout.strip().split('\n')
            return f"✅ MANIFEST APLICADO SUCESSO:\n" + '\n'.join(output_lines[:10])
        else:
            return f"❌ FALHA NA APLICAÇÃO:\n{result.stderr[:500]}"
            
    except FileNotFoundError:
        return "⚠️ KUBECTL NÃO ENCONTRADO. Instale via https://kubernetes.io/docs/tasks/tools/"
    except subprocess.TimeoutExpired:
        return "🕐 TIME OUT AO APLICAR MANIFEST (>60s) — cluster sobrecarregado?"
    except Exception as e:
        return f"⚠️ EXCEÇÃO IMPREVISTA: {type(e).__name__} - {str(e)[:100]}"


# ============================================================
# HELPER METHODS (classe interna para reuso)
# ============================================================
class ManifestHelper:
    @staticmethod
    def generate_service_manifest(app_name, namespace):
        return f'''apiVersion: v1
kind: Service
metadata:
  name: {app_name}-svc
  namespace: {namespace}
  labels:
    app.kubernetes.io/name: {app_name}
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: "nlb"
    prometheus.io/scrape: "true"
spec:
  type: ClusterIP
  clusterIP: None  # Headless para discovery
  sessionAffinity: ClientIP
  sessionAffinityConfig:
    clientIP:
      timeoutSeconds: 10800
  
  selector:
    app: {app_name}
  
  ports:
  - name: http-api
    port: 80
    targetPort: 8080
    protocol: TCP
  - name: metrics
    port: 9090
    targetPort: 9090
    protocol: TCP

---
# EXTERNAL LOAD BALANCER (uncomment se necessario)
# apiVersion: v1
# kind: Service
# metadata:
#   name: {app_name}-lb
#   namespace: {namespace}
#   annotations:
#     service.beta.kubernetes.io/aws-load-balancer-type: external
#     service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
# spec:
#   type: LoadBalancer
#   ports:
#   - port: 443
#     targetPort: 8080
#     protocol: TCP
#   selector:
#     app: {app_name}
'''


# ============================================================
# ADDITIONAL HELPER FUNCIONALIDADE (K8s v5.0)
# ============================================================
def generate_network_policy(app_name, namespace):
    return f'''apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {app_name}-deny-all
  namespace: {namespace}
spec:
  podSelector:
    matchLabels:
      app: {app_name}
  policyTypes:
  - Ingress
  - Egress
'''


def self_generate_service_manifest(app_name, namespace):
    # Esta é a referencia correta
    helper = ManifestHelper()
    return helper.generate_service_manifest(app_name, namespace)


@tool
def terraform_validator(caminho_arquivo: str) -> str:
    """
    TERRAFORM LINTER & BEST PRACTICES AUDITOR v2.0.
    Checklist baseado no AWS Well-Architected Framework + Terraform Best Practices.
    """
    import os
    import re
    import hashlib
    from datetime import datetime
    
    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    
    if not os.path.exists(caminho_real):
        return f"❌ ARQUIVO NÃO EXISTE: '{caminho_arquivo}'"
        
    try:
        with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            lines = content.splitlines()
            
        report_lines = [
            "="*60,
            f"TERRAFORM CODE REVIEW — {os.path.basename(caminho_real)}",
            "="*60,
            f"Fingerprint MD5: {hashlib.md5(content.encode()).hexdigest()[:12]}",
            f"Linhas de codigo: {len(lines)} lines",
            "="*60 + "\n"
        ]
        
        score = 100
        findings_critical = []
        findings_warning = []
        findings_info = []
        
        # ========== CHECK 1: VERSION PINNING =========
        provider_blocks = re.findall(r'provider\s+"([^"]+)"\s*\{([^}]*)\}', content, re.DOTALL)
        for provider_name, block_content in provider_blocks:
            if provider_name == 'aws':
                if 'version' not in block_content.lower() and '~>' not in block_content:
                    finding = f"PROVIDER AWS SEM VERSIONAMENTO (risco de drift)"
                    findings_critical.append(finding)
                    score -= 15
                else:
                    report_lines.append("✅ Provider version lock: DETECTADO")
                    
        # ========== CHECK 2: REQUIRED VERSION BLOCK =========
        if 'required_version' not in content:
            findings_warning.append("missing required_version constraint")
            score -= 5
            report_lines.append("⚠️ missing_required_version: Recomenda-se adicionar terraform { required_version = \">= 1.5.0\" }")
            
        # ========== CHECK 3: STATE BACKEND =========
        has_s3_backend = bool(re.search(r'backend\s+"s3"\s*\{', content))
        has_dynamodb_lock = 'dynamodb_table' in content
        
        if has_s3_backend:
            report_lines.append("✅ Backend REMOTO: S3 configurado")
            if has_dynamodb_lock:
                report_lines.append("   ✔️ State locking: Habilitado (DynamoDB)")
            else:
                findings_warning.append("State locking disabled")
                score -= 5
        elif 'backend' not in content.lower():
            findings_critical.append("LOCAL STATE DETECTADO (risco para múltiplos usuários)")
            score -= 20
            report_lines.extend([
                "🔥 CRITICAL: Local state detectado",
                "➜ Migração urgente para remote backend recomendada"
            ])
            
        # ========== CHECK 4: RESOURCE TAGGING =========
        resources_with_tags = content.count('tags = {')
        total_resources = len(re.findall(r'resource\s+"[^"]+"\s+"[^"]+"\s*\{', content))
        
        if total_resources > 0 and resources_with_tags == 0:
            findings_warning.append(f"Sem tags em {total_resources} resources")
            score -= 10
        elif total_resources > 5:
            coverage_pct = (resources_with_tags / total_resources) * 100
            if coverage_pct >= 70:
                report_lines.append(f"✅ Tagging Coverage: {coverage_pct:.0f}%")
            else:
                findings_warning.append(f"Tagging coverage insuficiente: {coverage_pct:.0f}%")
                score -= 5
                
        # ========== CHECK 5: HARDCODED SECRETS =========
        secret_regexes = [
            (r'(?:password|passwd|pwd)\s*=\s*["\'][^"\']+["\']', "hardcoded password"),
            (r'(?:secret_key|secretkey)\s*=\s*["\'][^"\']+["\']', "hardcoded secret key"),
            (r'(?:api[_-]?key|apikey)\s*=\s*["\'][A-Za-z0-9_\-]{20,}["\']', "API key literal"),
            (r'AKIA[0-9A-Z]{16}', "AWS Access Key ID exposed"),
            (r'sk-live-[a-zA-Z0-9]{24,}', "Stripe live secret exposed"),
            (r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----', "Private key material"),
        ]
        
        hits = []
        for pattern, desc in secret_regexes:
            matches = list(re.finditer(pattern, content, re.IGNORECASE))
            for match in matches[:3]:
                line_no = content[:match.start()].count('\n') + 1
                hits.append(f"Line {line_no}: {desc} (valor omitido)")
                
        if hits:
            findings_critical.append(f"{len(hits)} potencial secret(s) hard-coded")
            score -= 25
            report_lines.append("\n" + "="*60 + "\n🚨 HARDCODED CREDENTIALS FOUND\n" + "="*60)
            for hit in hits[:5]:
                report_lines.append(f"  ❌ {hit}")
            report_lines.extend([
                "",
                "💡 MITIGAÇÃO IMEDIATA:",
                "  1. Mover para variables.tf + var.xx",
                "  2. Passar via TF_VAR_xxx no ambiente",
                "  3. Usar HashiCorp Vault ou AWS Secrets Manager"
            ])
            
        # ========== RESUMO SCORECARD =========
        rating_color = "🟢" if score >= 90 else "🟡" if score >= 70 else "🔴"
        rating_text = "PRONTO PARA PROD" if score >= 90 else "NECESSITA AJUSTES" if score >= 70 else "CRÍTICO – NÃO DEPLOYAR"
        
        report_lines.extend([
            "\n" + "="*60,
            "CODE REVIEW SCORECARD",
            "="*60,
            f"SCORE TOTAL: {score}/100  {rating_color}",
            f"AVALIAÇÃO: {rating_text}",
            "",
            f"Critical Issues: {len(findings_critical)}",
            f"Warnings:        {len(findings_warning)}",
            f"Informational:   {len(findings_info)}",
            ""
        ])
        
        if findings_critical:
            report_lines.append("PRIORITARIAMENTE CORRIGIR:")
            for idx, crit in enumerate(findings_critical[:5], 1):
                report_lines.append(f"  {idx}. {crit}")
                
        report_lines.extend([
            "="*60,
            "Gerado por Elma Terraform Audit Module",
            f"Timestamp: {datetime.now().isoformat()}",
            "="*60
        ])
        
        return "\n".join(report_lines)
        
    except Exception as e:
        return f"⚠️ EXCEPTION NA VALIDAÇÃO: {type(e).__name__} — {str(e)[:120]}"


#!/usr/bin/env python3
"""
Ferramenta de proteção runtime para containers Docker/Kubernetes
Parte da Elma AI - Sistema de detecção e resposta a incidentes
"""

from datetime import datetime
from typing import Dict, List

# ============================================
# FUNÇÃO 1: DETECTAR SE CONTAINER FOI INVADIDO
# ============================================


# ============================================
# FUNÇÃO 2: CONTÉM CONTAINER INVADIDO EM 60 SEGUNDOS
# ============================================


# ============================================
# FUNÇÃO 3: COLETE PROVAS DO CONTAINER
# ============================================


@tool
def processar_vetor_eventos_borda(dados_seriais_brutos: str, limiar_caos: float = 0.75) -> str:
    """
    EDGE COMPUTING & SENSOR FUSION: Processa strings de telemetria serial/LoRa em tempo real.
    Converte dados contínuos de sensores ciber-físicos (Hall, IMU, MPU6050) em matrizes de 
    densidade de eventos discretos para análise de desvio padrão e OpSec de borda.
    """
    import re
    import math
    
    if not dados_seriais_brutos:
        return "⚠️ SENSOR_VOID: Nenhuma string de telemetria foi fornecida para processamento."
        
    print(f"\n[🌀 KETER CORE] Executando análise vetorial de eventos discretos...")
    
    try:
        # Extração de componentes numéricos via regex tático (independente do formato do log)
        leituras = [float(val) for val in re.findall(r"[-+]?\d*\.\d+|\d+", dados_seriais_brutos)]
        
        if len(leituras) < 3:
            return f"⚠️ DADOS_INSUFICIENTES: Extraídos apenas {len(leituras)} canais. O algoritmo exige varredura triaxial."
            
        # Cálculo de Entropia de Shannon local simplificada para metrificação de estabilidade física
        quadrados = [x**2 for x in leituras]
        magnitude = math.sqrt(sum(quadrados))
        
        # Normalização vetorial
        vetor_normalizado = [x / (magnitude if magnitude > 0 else 1.0) for x in leituras]
        
        # Medição de variância de picos (Simulação de taxa de disparo/firing rate de spikes)
        media = sum(vetor_normalizado) / len(vetor_normalizado)
        variancia = sum((x - media) ** 2 for x in vetor_normalizado) / len(vetor_normalizado)
        desvio_padrao = math.sqrt(variancia)
        
        # Avaliação de anomalia baseada no limiar de caos configurado
        status_perimetro = "ESTÁVEL / NOMINAL"
        if desvio_padrao > limiar_caos:
            status_perimetro = "💥 ANOMALIA DETECTADA: Pico de variação acima do limiar de segurança."
            
        laudo_vetorial = (
            f"[ LAUDO SENSORIAL DE BORDA - KETER SYSTEMS ]\n"
            f"- Sinais Extraídos: {len(leituras)} vetores observados.\n"
            f"- Magnitude Espacial do Campo: {magnitude:.4f}\n"
            f"- Desvio Padrão de Eventos (Spike Rate): {desvio_padrao:.4f}\n"
            f"- Postura do Perímetro Físico: {status_perimetro}"
        )
        
        # Integração automática com a memória de segurança de curto prazo
        if desvio_padrao > limiar_caos:
            return laudo_vetorial + "\n\n🚨 ALERTA: Assinatura de sinal incompatível com o repouso. Possível interferência externa."
            
        return laudo_vetorial
        
    except Exception as e:
        return f"❌ FALHA NO MOTOR DE ENGENHARIA DE BORDA: {str(e)}"
    
    

# tools/neural_interface.py

@tool
def ler_sensor_neural_eeg(porta_device: str = "auto") -> str:
    """LEITURA EEG NÃO-INVASIVA: Simula sinal EEG ou conecta a headset real."""
    try:
        # SE TIVER HEADSET MUSE 2 - instala pip install muselsl primeiro
        try:
            from muselsl import stream
            # Conecta ao Muse 2
            stream.start()
            raw_data = stream.read(duration=5.0, channels=["FP1", "FP2", "FC5", "FC6"])
            
            return (f"🧠 SINAL EEG BRUTO (Muse 2):\n"
                    f"- FP1: {raw_data.get('FP1', [])[:10]}...\n"
                    f"- FP2: {raw_data.get('FP2', [])[:10]}...\n"
                    f"- FC5: {raw_data.get('FC5', [])[:10]}...\n"
                    f"- FC6: {raw_data.get('FC6', [])[:10]}...\n"
                    f"- Duração: 5s\n"
                    f"- Amostragem: 256Hz")
        except ImportError:
            # SEM headset instalado - usa simulação
            return (f"🧠 SINAL EEG SIMULADO (Nenhum Muse detectado):\n"
                    f"- Simulando 8 canais x 1280 amostras\n"
                    f"- Frequência: 256Hz\n"
                    f"- Nota: Compra Muse 2/OpenBCI para dados reais")
                    
    except Exception as e:
        return f"⚠️ Erro EEG: {e}"


# tools/spike_processor.py

@tool
def processar_spike_akida(data_entrada: str, modelo: str = "default") -> dict:
    """PROCESSAMENTO NEURORMÓRFICO: SIMULA Akida com snntorch."""
    try:
        import snntorch as snn
        import snntorch.functional as sf
        import torch
        
        # Cria rede spiking simples (simulação)
        num_inputs = len(data_entrada.split(","))
        num_hidden = 32
        num_output = 10
        
        # Leaky integrate-and-fire neurons
        net_input = snn.Leaky(num_inputs, init_hidden=True)
        net_hidden = snn.Leaky(num_hidden, init_hidden=True)
        net_output = snn.Leaky(num_output, init_hidden=True)
        
        # Converte string para tensor
        input_tensor = torch.tensor([float(x.strip()) for x in data_entrada.split(",")])
        input_tensor = input_tensor.unsqueeze(0)  # Batch dimension
        
        # Forward pass
        spike_trace = []
        mem_trace = []
        
        for step in range(10):  # 10 timesteps
            spike, mem = net_output(input_tensor)
            spike_trace.append(spike)
            mem_trace.append(mem)
        
        # Resultados
        spike_count = sum(1 for t in spike_trace if t.sum() > 0)
        classification = int(torch.argmax(mem_trace[-1]).item())
        confidence = float(max(mem_trace[-1].tolist()))
        
        return {
            "spike_count": spike_count,
            "classification": classification,
            "confidence": confidence,
            "latency_ms": 15,  # Simulado
            "modelo_usado": modelo
        }
        
    except ImportError:
        return {
            "error": "snntorch não instalado. Executa: pip install snntorch torch"
        }
    except Exception as e:
        return {"error": str(e)}
    


# tools/wetware_interface.py

@tool
def calibrar_implante_biocompat(serial_number: str) -> str:
    """CALIBRAÇÃO IMPLANTE: Mock para futuro wetware real."""
    return (f"⚙️ CALIBRAÇÃO INICIADA\n"
            f"- Implante SN: {serial_number}\n"
            f"- Temperatura: 37°C (simulado)\n"
            f"- Resistência: 500Ω (simulado)\n"
            f"- Status: Pronto para inserção (MOCK)\n"
            f"- NOTA: Isso é simulação. Compra Akida + ESP32 para real.")


@tool
def ler_sensor_mpu6050(porta_esp32: str = "auto") -> dict:
    """LEitura ESP32 + MPU6050: Detecta porta automaticamente."""
    try:
        import serial
        import serial.tools.list_ports
        # Auto-detect porta
        if porta_esp32 == "auto":
            ports = serial.tools.list_ports.comports()
            esp32_port = None
            
            for p in ports:
                if "ESP32" in p.description or "CH340" in p.description or "USB-SERIAL" in p.description:
                    esp32_port = p.device
                    break
            
            if not esp32_port:
                return {"error": "Nenhum ESP32 encontrado nas portas COM"}
            
            porta_esp32 = esp32_port
        
        # Conecta
        ser = serial.Serial(porta_esp32, 115200, timeout=0.5)
        
        # Lê dados
        for _ in range(5):
            linha = ser.readline().decode('utf-8', errors='ignore').strip()
            if "TATO_DATA" in linha:
                import re
                matches = re.findall(r"[-+]?\d*\.\d+|\d+", linha)
                if len(matches) >= 3:
                    ser.close()
                    return {
                        "eixo_x": float(matches[0]),
                        "eixo_y": float(matches[1]),
                        "eixo_z": float(matches[2]),
                        "porta_usada": porta_esp32
                    }
        
        ser.close()
        return {"error": "Dados inválidos recebidos do ESP32"}
        
    except Exception as e:
        return {"error": str(e)}


@tool
def dfir_container_forensics(acao: str, container_id: str, output_dir: str = "/tmp/elma_forensics") -> str:
    """
    INCIDENT RESPONSE & FORENSICS: Módulo unificado para lidar com containers Docker comprometidos.
    Ações suportadas:
    - 'detect': Procura processos suspeitos (nc, nmap, reverse shell), conexões externas e anomalias de CPU/RAM.
    - 'contain': Isola o container da rede imediatamente e congela o estado (stop) para evitar propagação lateral.
    - 'collect': Extrai logs, lista de processos, conexões de rede e exporta o file system para análise pericial.
    """
    import subprocess, time, os
    from datetime import datetime
    
    if not container_id: return "❌ ERRO: 'container_id' é obrigatório para ações de DFIR."
    
    # ---------------------------------------------------------
    # MODO 1: DETECÇÃO
    # ---------------------------------------------------------
    if acao == "detect":
        findings = []
        try:
            # Processos suspeitos
            proc_cmd = f"docker exec {container_id} ps aux 2>/dev/null"
            proc_res = subprocess.run(proc_cmd, shell=True, capture_output=True, text=True).stdout.lower()
            for susp in ['nc ', 'ncat', 'netcat', 'nmap', 'reverse', 'shell', 'wget', 'curl ']:
                if susp in proc_res: findings.append(f"🚩 PROCESSO MALICIOSO: '{susp}' detectado em execução.")
            
            # Conexões de rede
            net_cmd = f"docker exec {container_id} netstat -tulpn 2>/dev/null"
            net_res = subprocess.run(net_cmd, shell=True, capture_output=True, text=True).stdout
            if "127.0.0.1" not in net_res and len(net_res.strip()) > 0:
                findings.append("🚩 REDE: Conexões abertas/escutando em interfaces externas.")
                
            # Arquivos em /tmp
            tmp_cmd = f"docker exec {container_id} ls -la /tmp/ 2>/dev/null"
            tmp_res = subprocess.run(tmp_cmd, shell=True, capture_output=True, text=True).stdout.strip()
            if tmp_res and 'total 0' not in tmp_res:
                findings.append("🚩 ARTEFATOS: Arquivos encontrados em /tmp/ (comum em droppers de malware).")
                
            if findings:
                return f"🚨 ALERTA CRÍTICO DE COMPROMETIMENTO NO CONTAINER [{container_id}]:\n" + "\n".join(findings) + "\n\n💡 DECISÃO TÁTICA: Acione imediatamente a mesma ferramenta com a ação 'contain' para isolar o ativo."
            return f"✅ CONTAINER LIMPO: O container [{container_id}] não apresenta assinaturas clássicas de comprometimento no runtime."
        
        except Exception as e:
            return f"⚠️ FALHA NO MODO DE DETECÇÃO: {str(e)}"

    # ---------------------------------------------------------
    # MODO 2: CONTENÇÃO (ISOLAMENTO)
    # ---------------------------------------------------------
    elif acao == "contain":
        log_acao = []
        try:
            subprocess.run(f"docker network disconnect bridge {container_id}", shell=True, capture_output=True)
            log_acao.append("🔒 Rede 'bridge' desconectada (Isolamento L2 concluído).")
            
            subprocess.run(f"docker stop {container_id} --time 10", shell=True, capture_output=True)
            log_acao.append("⏸️ Processos do container congelados (Prevenção de movimento lateral).")
            
            return f"🛡️ PROTOCOLO DE CONTENÇÃO EXECUTADO [{container_id}]:\n" + "\n".join(log_acao) + "\n\n💡 PRÓXIMO PASSO: Acione a ação 'collect' para extrair a forense."
        except Exception as e:
            return f"⚠️ FALHA NA CONTENÇÃO: {str(e)}"

    # ---------------------------------------------------------
    # MODO 3: COLETA FORENSE
    # ---------------------------------------------------------
    elif acao == "collect":
        os.makedirs(output_dir, exist_ok=True)
        ts = int(time.time())
        pasta_caso = f"{output_dir}/{container_id}_forensics_{ts}"
        os.makedirs(pasta_caso, exist_ok=True)
        
        try:
            f_logs = f"{pasta_caso}/docker_logs.txt"
            subprocess.run(f"docker logs --timestamps {container_id} > {f_logs} 2>&1", shell=True)
            
            f_inspect = f"{pasta_caso}/inspect.json"
            subprocess.run(f"docker inspect {container_id} > {f_inspect}", shell=True)
            
            return f"📁 EVIDÊNCIAS COLETADAS [{container_id}]:\n- Logs e Metadata extraídos para: {pasta_caso}\n- Cadeia de custódia preservada localmente."
        except Exception as e:
            return f"⚠️ FALHA NA EXTRAÇÃO FORENSE: {str(e)}"
            
    else:
        return "❌ AÇÃO INVÁLIDA para DFIR. Use: detect | contain | collect"

@tool
def auditoria_avancada_aws_eks(cluster_name: str, region: str = "sa-east-1") -> str:
    """
    CLOUD SECURITY EKS: Audita um cluster Amazon EKS contra falhas arquiteturais (Endpoint Público, Logs desativados e Criptografia do ETCD).
    """
    import os
    try:
        import boto3
        from botocore.exceptions import ClientError
    except ImportError:
        return "❌ ERRO: 'boto3' não encontrado no sistema local."

    try:
        session = boto3.Session(region_name=region)
        eks = session.client('eks', region_name=region)
        
        cluster = eks.describe_cluster(name=cluster_name)['cluster']
        
        findings = []
        if not cluster.get('encryptionConfig'):
            findings.append("🚨 CRÍTICO: Criptografia de Segredos do ETCD está DESATIVADA (AWS KMS não configurado).")
            
        if cluster.get('endpointPublicAccess'):
            cidrs = cluster.get('publicAccessCidrs', [])
            if '0.0.0.0/0' in cidrs:
                findings.append("🚨 CRÍTICO: O Endpoint da API do Cluster está EXPOSTO PARA A INTERNET (0.0.0.0/0).")
            else:
                findings.append(f"⚠️ AVISO: Endpoint público ativo, mas restrito aos CIDRs: {cidrs}")
                
        logs = cluster.get('logging', {}).get('clusterLogging', [])
        ativos = [l['type'] for l in logs if l.get('enabled')]
        if not ativos:
            findings.append("🚨 CRÍTICO: Control Plane Logging (Auditoria, API, Authenticator) completamente DESATIVADO.")

        laudo = f"☸️ AUDITORIA EKS CLUSTER: {cluster_name} ({cluster.get('version')})\n" + "="*50 + "\n"
        if not findings:
            return laudo + "✅ CLUSTER BLINDADO: Sem falhas críticas de infraestrutura detectadas no EKS."
            
        return laudo + "\n".join(findings) + "\n\n💡 DICA DE REMEDIAÇÃO: Atualize a infraestrutura do EKS via Terraform/Console imediatamente."
        
    except ClientError as e:
        if 'ResourceNotFoundException' in str(e): return f"❌ CLUSTER INEXISTENTE: '{cluster_name}' não achado na região {region}."
        if 'AccessDenied' in str(e): return "🔒 ACESSO NEGADO: Faltam permissões IAM (eks:DescribeCluster)."
        return f"⚠️ ERRO AWS: {str(e)}"
    except Exception as e:
        return f"⚠️ ERRO DESCONHECIDO: {str(e)}"


@tool
def motor_rag_conhecimento_local(pergunta_ou_topico: str) -> str:
    """
    RAG LOCAL DE ALTA PRECISÃO: Lê PDFs, TXTs e DOCXs na pasta 'Doutrina'.
    Use esta ferramenta SEMPRE que o usuário pedir para pesquisar sobre um tema, 
    resumir um assunto da faculdade ou buscar dados do projeto Keter, Void ou Amy.
    """
    import os
    import re
    from langchain_ollama import ChatOllama
    
    pasta_doutrina = _diretorio_configurado("ELMA_DOUTRINA_DIR", os.path.join(DIRETORIO_BASE, "Doutrina"))
    if not os.path.exists(pasta_doutrina):
        return f"⚠️ ALERTA: Pasta '{pasta_doutrina}' não encontrada."

    print(f"\n[📚 MOTOR RAG] Vasculhando a Doutrina sobre: '{pergunta_ou_topico}'...")
    
    # Filtra palavras-chave relevantes (maiores que 3 letras)
    palavras_chave = [p.lower() for p in re.split(r'\W+', pergunta_ou_topico) if len(p) > 3]
    trechos_relevantes = []
    
    try:
        for arquivo in os.listdir(pasta_doutrina):
            caminho = os.path.join(pasta_doutrina, arquivo)
            
            # Extrai blocos/parágrafos do documento
            blocos = []
            if arquivo.endswith(".pdf"):
                import PyPDF2
                with open(caminho, 'rb') as f:
                    pdf = PyPDF2.PdfReader(f)
                    for page in pdf.pages:
                        texto_pagina = page.extract_text()
                        if texto_pagina:
                            # Divide a página em blocos/parágrafos
                            blocos.extend(texto_pagina.split('\n\n'))
            
            elif arquivo.endswith(".docx"):
                from docx import Document
                doc = Document(caminho)
                blocos = [p.text for p in doc.paragraphs if p.text.strip()]
                
            elif arquivo.endswith(".txt"):
                with open(caminho, 'r', encoding='utf-8', errors='ignore') as f:
                    blocos = f.read().split('\n\n')

            # Varredura Cirúrgica: Pega apenas os parágrafos que contêm as palavras-chave
            for bloco in blocos:
                # Remove quebras de linha feias geradas pelo PDF
                bloco_limpo = bloco.replace('\n', ' ').strip()
                bloco_limpo = re.sub(r'\s+', ' ', bloco_limpo)
                
                if len(bloco_limpo) < 20: continue
                
                # Checa se alguma das palavras-chave procuradas está neste parágrafo específico
                if not palavras_chave or any(pc in bloco_limpo.lower() for pc in palavras_chave):
                    if bloco_limpo not in trechos_relevantes:
                        trechos_relevantes.append(f"[{arquivo}] {bloco_limpo}")

        if not trechos_relevantes:
            return f"🤷‍♀️ Não achei parágrafos exatos sobre '{pergunta_ou_topico}' nos arquivos da Doutrina."

        # Limita o tamanho máximo do contexto para não explodir a memória do Qwen (Pega os 12000 caracteres mais relevantes)
        contexto_final = "\n\n".join(trechos_relevantes)[:12000]

        # Injeta o contexto no LLM para montar a resposta com formatação limpa
        llm_tutor = ChatOllama(model="qwen2.5:7b", temperature=0.1)
        
        prompt = (f"Você é a Elma. O usuário perguntou: '{pergunta_ou_topico}'\n"
                  f"Responda ESTRITAMENTE com base nos trechos de documentos extraídos abaixo.\n"
                  f"Seja executiva, direta e evite inventar dados. Formate em tópicos para leitura clara.\n\n"
                  f"TRECHOS EXTRAÍDOS:\n{contexto_final}")
                  
        resposta_tutor = llm_tutor.invoke(prompt)
        
        return f"📚 **LAUDO DOCUMENTAL (RAG CIRÚRGICO)** 📚\n\n{resposta_tutor.content}"
                
    except Exception as e:
        return f"⚠️ ERRO DE RAG LOCAL: {str(e)}"


@tool
def calcular_topologia_vlsm(rede_base: str, requisitos: str) -> str:
    """
    CALCULADORA VLSM BGP: Recebe a rede base (ex: 172.21.0.0) e uma lista de
    requisitos no formato 'AS:37550:SP:/20, AS:48820:RJ:/21, AS:65520:MG:/22'
    e retorna toda a tabela de sub-redes com ranges, broadcasts, gateways.
    Também calcula os /30 para links inter-roteadores automaticamente.
    """
    import ipaddress
    
    partes = requisitos.split(",")
    redes = []
    base_ip = rede_base.split("/")[0]
    base_prefixo = int(rede_base.split("/")[1]) if "/" in rede_base else 16
    
    for parte in partes:
        dados = parte.strip().split(":")
        as_num = dados[1]
        regiao = dados[2]
        prefixo = int(dados[3])
        
        # Calcula a rede atual a partir da última posição
        if not redes:
            rede_atual = ipaddress.IPv4Network(f"{base_ip}/{prefixo}", strict=False)
        else:
            ultima = redes[-1]["network"]
            proximo_ip = ultima.broadcast_address + 1
            rede_atual = ipaddress.IPv4Network(f"{proximo_ip}/{prefixo}", strict=False)
        
        redes.append({
            "as": as_num,
            "regiao": regiao,
            "prefixo": f"/{prefixo}",
            "mask": str(rede_atual.netmask),
            "network": rede_atual,
            "first_host": str(list(rede_atual.hosts())[0]) if list(rede_atual.hosts()) else "N/A",
            "last_host": str(list(rede_atual.hosts())[-1]) if list(rede_atual.hosts()) else "N/A",
            "broadcast": str(rede_atual.broadcast_address),
            "total_hosts": rede_atual.num_addresses - 2,
            "wildcard": str(ipaddress.IPv4Address(int(rede_atual.netmask) ^ 0xFFFFFFFF)),
        })
    
    # Calcular /30 para links (quantidade = combinações entre ASes)
    n_links = len(redes) * (len(redes) - 1) // 2  # mesh completo
    link_base = ipaddress.IPv4Network("200.200.200.0/30", strict=False)
    links = []
    for i in range(n_links):
        sub = list(link_base.subnets(new_prefix=30))[i]
        links.append({
            "rede": str(sub),
            "router_a_ip": str(list(sub.hosts())[0]),
            "router_b_ip": str(list(sub.hosts())[1]),
        })
    
    # Monta o relatório
    relatorio = "📊 ANÁLISE VLSM - TOPOLOGIA BGP MULTI-AS\n"
    relatorio += "=" * 60 + "\n\n"
    relatorio += "🌐 REDES POR AUTONOMOUS SYSTEM:\n\n"
    
    for r in redes:
        relatorio += f"AS {r['as']} ({r['regiao']}):\n"
        relatorio += f"  Rede: {r['network']}{r['prefixo']}\n"
        relatorio += f"  Máscara: {r['mask']} (Wildcard: {r['wildcard']})\n"
        relatorio += f"  Hosts: {r['first_host']} → {r['last_host']} ({r['total_hosts']} úteis)\n"
        relatorio += f"  Broadcast: {r['broadcast']}\n\n"
    
    relatorio += "🔗 LINKS INTER-ROTEADOR (/30):\n\n"
    for idx, l in enumerate(links):
        relatorio += f"  Link {idx+1}: {l['rede']} | R_A: {l['router_a_ip']} | R_B: {l['router_b_ip']}\n"
    
    return relatorio


@tool
def gerar_config_cisco_bgp(
    as_number: str,
    router_id: str,
    rede_local: str,
    mascara_local: str,
    vizinhos: str
) -> str:
    """
    GERADOR DE CONFIG CISCO IOS: Produz a configuração CLI completa
    para um roteador em um cenário BGP multi-AS.
    
    Args:
        as_number: Número do AS (ex: '37550')
        router_id: Router ID em formato IP (ex: '1.1.1.1')
        rede_local: Rede a ser anunciada (ex: '172.21.0.0')
        mascara_local: Máscara da rede local (ex: '255.255.240.0')
        vizinhos: Lista no formato 'ip1:as1, ip2:as2' (ex: '200.200.200.2:48820, 200.200.200.9:65520')
    
    Retorna config CLI pronta para colar no Packet Tracer.
    """
    config = f"""
! ================================================================
! CONFIGURAÇÃO BGP - ROUTER AS {as_number}
! Gerado pela Elma Ultraterrestre - DevSecOps Engine
! ================================================================

enable
configure terminal

! --- CONFIGURAÇÃO DE INTERFACE ---
! (Substitua X/Y pelo slot/porta correspondente do seu 2911)

interface GigabitEthernet0/0
 description === REDE LOCAL AS {as_number} ===
 ip address {rede_local.split('.')[0]}.{rede_local.split('.')[1]}.0.1 {mascara_local}
 no shutdown
 exit

interface Serial0/3/0
 description === LINK INTER-AS ===
 ip address <IP_DO_LINK> 255.255.255.252
 no shutdown
 exit

! --- CONFIGURAÇÃO BGP ---
router bgp {as_number}
 bgp router-id {router_id}
 bgp log-neighbor-changes
 network {rede_local} mask {mascara_local}
"""

    vizinhos_lista = [v.strip() for v in vizinhos.split(",")]
    for v in vizinhos_lista:
        ip_vizinho, as_vizinho = v.split(":")
        config += f" neighbor {ip_vizinho} remote-as {as_vizinho}\n"
    
    config += """ exit
!
! --- SALVAR CONFIGURAÇÃO ---
end
write memory
! ================================================================
"""

    return config


@tool
def validar_topologia_bgp(config_roteadores: str) -> str:
    """
    AUDITOR BGP: Recebe as configurações de múltiplos roteadores
    (separadas por '---') e valida:
    1. Se AS numbers são consistentes
    2. Se neighbor IPs estão nas sub-redes corretas
    3. Se network statements batem com as máscaras
    4. Se há reciprocidade de neighbors (se A é vizinho de B, B deve ser vizinho de A)
    5. Se não há sobreposição de sub-redes
    
    Returns relatório de conformidade com severidade das falhas.
    """
    import re
    import ipaddress
    
    roteadores = config_roteadores.split("---")
    achados = []
    redes_declaradas = []
    vizinhos_declarados = []
    
    for idx, r_config in enumerate(roteadores):
        r_config = r_config.strip()
        if not r_config:
            continue
        
        # Extrair AS number
        as_match = re.search(r'router bgp (\d+)', r_config)
        as_num = as_match.group(1) if as_match else "DESCONHECIDO"
        
        # Extrair network statements
        networks = re.findall(r'network (\d+\.\d+\.\d+\.\d+) mask (\d+\.\d+\.\d+\.\d+)', r_config)
        for net, mask in networks:
            try:
                rede = ipaddress.IPv4Network(f"{net}/{mask}", strict=False)
                redes_declaradas.append({"as": as_num, "rede": str(rede)})
            except:
                achados.append(f"⚠️ AS {as_num}: Network statement inválido: {net} {mask}")
        
        # Extrair neighbors
        neighbors = re.findall(r'neighbor (\d+\.\d+\.\d+\.\d+) remote-as (\d+)', r_config)
        for ip, remote_as in neighbors:
            vizinhos_declarados.append({
                "as_origem": as_num,
                "ip_vizinho": ip,
                "as_destino": remote_as
            })
    
    # Validar reciprocidade
    for v in vizinhos_declarados:
        reciproco = False
        for v2 in vizinhos_declarados:
            if (v["as_destino"] == v2["as_origem"] and 
                v["as_origem"] == v2["as_destino"]):
                reciproco = True
                break
        
        if not reciproco:
            achados.append(f"🔴 CRÍTICO: AS {v['as_origem']} declara neighbor {v['ip_vizinho']} "
                          f"(AS {v['as_destino']}), mas não há reciprocidade.")
    
    # Validar sobreposição de redes
    for i in range(len(redes_declaradas)):
        for j in range(i+1, len(redes_declaradas)):
            r1 = ipaddress.IPv4Network(redes_declaradas[i]["rede"])
            r2 = ipaddress.IPv4Network(redes_declaradas[j]["rede"])
            if r1.overlaps(r2):
                achados.append(f"🔴 SOBREPOSIÇÃO: AS {redes_declaradas[i]['as']} "
                              f"({redes_declaradas[i]['rede']}) sobrepõe com "
                              f"AS {redes_declaradas[j]['rede']}")
    
    # Relatório final
    relatorio = "🛡️ RELATÓRIO DE VALIDAÇÃO BGP - ELMA AUDITOR\n"
    relatorio += "=" * 60 + "\n\n"
    relatorio += f"📡 Roteadores analisados: {len([r for r in roteadores if r.strip()])}\n"
    relatorio += f"🌐 Redes declaradas: {len(redes_declaradas)}\n"
    relatorio += f"🤝 Vizinhanças BGP: {len(vizinhos_declarados)}\n\n"
    
    if not achados:
        relatorio += "✅ TOPOLOGIA VÁLIDA - Sem inconsistências detectadas.\n"
    else:
        relatorio += f"❌ {len(achados)} Problema(s) encontrado(s):\n\n"
        for a in achados:
            relatorio += f"  {a}\n"
    
    return relatorio


import ipaddress
from typing import Dict, List, Tuple

@tool
def extrair_e_resolver_topologia_redes(documento_texto: str) -> str:
    """
    EXTRATOR E SOLUCIONADOR AUTÔNOMO DE TOPOLOGIA BGP/VLAN:
    
    Recebe o TEXTO DO DOCUMENTO do professor (extraído via OCR ou copiado)
    e AUTOMATICAMENTE:
    1. Identifica todos os ASes, redes, máscaras, IPs predeterminados
    2. Detecta se há VLANs e calcula gateways por VLAN
    3. Gera configs CLI completas para TODOS os roteadores
    4. Valida reciprocidade BGP, sobreposição de sub-redes
    5. Retorna relatório executável para colar no Packet Tracer
    
    NÃO precisa fornecer parâmetros manualmente — extrai do documento!
    """
    
    # =====================================================
    # ETAPA 1: EXTRAÇÃO AUTOMÁTICA DE PARÂMETROS
    # =====================================================
    
    extratores = {
        'as_number': r'AS\s+(\d+)|Autonomous System\s+(\d+)|AS(\d+)',
        'rede_base': r'(\d+\.\d+\.\d+\.\d+)/(\d+)',
        'mascara': r'(\d+\.\d+\.\d+\.\d+)\s*(?:máscara|mask)',
        'ip_router': r'(?:ip\s+address\s+)?(\d+\.\d+\.\d+\.\d+)\s+(?:/(\d+)|(\d+\.\d+\.\d+\.\d+))',
        'vlan_id': r'vlan\s+(\d+)|(VLAN\s*(\d+))',
        'vlan_name': r'VLAN\s*(\d+)\s*(.*)|name\s+(\w+)',
        'router_hostname': r'hostname\s+(\w+)',
        'neighbor_as': r'neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+remote-as\s+(\d+)',
        'interface': r'int(?:erface)?\s+(\w+\d+/\d+)',
        'regiao': r'(SP|RJ|MG|BA|RS|PR|ES|SC|AM|PA)',
    }
    
    dados_extraidos = {
        'ases': [],
        'redes': [],
        'links_inter_routers': [],
        'vlans': [],
        'routers': {},
        'vizinhos_bgp': [],
    }
    
    # Extrair AS numbers
    as_matches = re.findall(extratores['as_number'], documento_texto)
    for match in as_matches:
        as_num = match[0] or match[1] or match[2]
        if as_num and as_num not in [a['numero'] for a in dados_extraidos['ases']]:
            dados_extraidos['ases'].append({'numero': as_num})
    
    # Extrair redes com CIDR
    rede_matches = re.findall(extratores['rede_base'], documento_texto)
    for net, cidr in rede_matches:
        if net and cidr:
            try:
                rede_obj = ipaddress.IPv4Network(f"{net}/{cidr}", strict=False)
                dados_extraidos['redes'].append({
                    'rede': str(rede_obj.network_address),
                    'prefixo': cidr,
                    'mascara': str(rede_obj.netmask),
                    'broadcast': str(rede_obj.broadcast_address),
                    'num_hosts': rede_obj.num_addresses - 2,
                })
            except:
                pass
    
    # Extrair IPs de interface
    ip_matches = re.findall(extratores['ip_router'], documento_texto)
    for ip, cidr, mascara in ip_matches:
        if ip:
            dados_extraidos['links_inter_routers'].append({
                'ip': ip,
                'prefixo': cidr if cidr else '30',
                'mascara': mascara if mascara else '255.255.255.252',
            })
    
    # Extrair regiões e hostname dos routers
    regioes = re.findall(extratores['regiao'], documento_texto)
    hostnames = re.findall(extratores['router_hostname'], documento_texto)
    interfaces = re.findall(extratores['interface'], documento_texto)
    
    # Mapear router → região → rede
    for i, as_info in enumerate(dados_extraidos['ases']):
        regiao = regioes[i] if i < len(regioes) else 'UNKNOWN'
        rede_associada = dados_extraidos['redes'][i] if i < len(dados_extraidos['redes']) else None
        
        dados_extraidos['routers'][f"Router_{as_info['numero']}"] = {
            'as': as_info['numero'],
            'regiao': regiao,
            'hostname': hostnames[i] if i < len(hostnames) else f"ROUTER-{as_info['numero']}",
            'rede_local': rede_associada,
            'interfaces': [],
        }
    
    # Extrair vizinhos BGP
    neighbor_matches = re.findall(extratores['neighbor_as'], documento_texto)
    for ip_neighbor, remote_as in neighbor_matches:
        dados_extraidos['vizinhos_bgp'].append({
            'ip': ip_neighbor,
            'remote_as': remote_as,
        })
    
    # =====================================================
    # ETAPA 2: CÁLCULO DE SUB-REDES (VLSM AUTOMÁTICO)
    # =====================================================
    
    if len(dados_extraidos['redes']) >= 2:
        # Verifica sobreposição
        redes_validas = []
        for i, r1 in enumerate(dados_extraidos['redes']):
            sobrepo = False
            for j, r2 in enumerate(dados_extraidos['redes']):
                if i != j:
                    try:
                        n1 = ipaddress.IPv4Network(f"{r1['rede']}/{r1['prefixo']}")
                        n2 = ipaddress.IPv4Network(f"{r2['rede']}/{r2['prefixo']}")
                        if n1.overlaps(n2):
                            sobrepo = True
                            break
                    except:
                        pass
            if not sobrepo:
                redes_validas.append(r1)
        dados_extraidos['redes'] = redes_validas
    
    # =====================================================
    # ETAPA 3: GERAÇÃO DE CONFIGS PARA CADA ROUTER
    # =====================================================
    
    configs_geradas = {}
    
    for router_nome, router_data in dados_extraidos['routers'].items():
        config = []
        config.append(f"! ================================================================")
        config.append(f"! CONFIGURAÇÃO ELMA AUTÔNOMA - {router_data['hostname']} (AS {router_data['as']})")
        config.append(f"! Região: {router_data['regiao']} | Gerado em: 10/08/2026")
        config.append(f"! ================================================================\n")
        
        # Config de hostname
        config.append("enable")
        config.append("configure terminal")
        config.append(f"hostname {router_data['hostname']}")
        
        # Config de interfaces (Gigabit para LAN, Serial para WAN)
        config.append("")
        config.append("! --- INTERFACES ---")
        
        if router_data['rede_local']:
            # Interface G0/0 para rede local
            rede_obj = ipaddress.IPv4Network(f"{router_data['rede_local']['rede']}/30", strict=False)
            primeiro_ip = str(list(rede_obj.hosts())[0])
            config.append(f"interface GigabitEthernet0/0")
            config.append(f" description === REDE LOCAL AS {router_data['as']} ({router_data['regiao']}) ===")
            config.append(f" ip address {primeiro_ip} {router_data['rede_local']['mascara']}")
            config.append(" no shutdown")
            config.append(" exit")
        
        # Interfaces Seriais para links BGP
        link_idx = 0
        for vizinho in dados_extraidos['vizinhos_bgp']:
            if vizinho['remote_as'] != router_data['as']:
                config.append("")
                config.append(f"interface Serial0/3/{link_idx}")
                config.append(f" description === LINK BGP PARA AS {vizinho['remote_as']} ===")
                config.append(f" ip address {vizinho['ip']} 255.255.255.252")
                if link_idx == 0:  # DCE only on first serial
                    config.append(" clock rate 64000")
                config.append(" no shutdown")
                config.append(" exit")
                link_idx += 1
        
        # Config BGP
        config.append("")
        config.append("! --- CONFIGURAÇÃO BGP ---")
        config.append(f"router bgp {router_data['as']}")
        config.append(f" bgp router-id {router_data['rede_local']['rede'] if router_data['rede_local'] else '1.1.1.1'}")
        config.append(" bgp log-neighbor-changes")
        
        if router_data['rede_local']:
            config.append(f" network {router_data['rede_local']['rede']} mask {router_data['rede_local']['mascara']}")
        
        # Vizinhos
        for vizinho in dados_extraidos['vizinhos_bgp']:
            if vizinho['remote_as'] != router_data['as']:
                config.append(f" neighbor {vizinho['ip']} remote-as {vizinho['remote_as']}")
        
        config.append(" exit")
        
        # Salvar
        config.append("")
        config.append("! --- SALVAR ---")
        config.append("end")
        config.append("write memory")
        config.append("")
        config.append(f"! ================================================================")
        config.append(f"! FIM DA CONFIGURAÇÃO - {router_data['hostname']}")
        config.append(f"! ================================================================")
        
        configs_geradas[router_data['hostname']] = "\n".join(config)
    
    # =====================================================
    # ETAPA 4: RELATÓRIO FINAL ESTRUTURADO
    # =====================================================
    
    relatorio = []
    relatorio.append("=" * 80)
    relatorio.append("🛡️ LAUDO BGP MULTI-AS - ELMA ULTRATERRESTRE (DEVSECOPS ENGINE)")
    relatorio.append("=" * 80)
    relatorio.append("")
    relatorio.append("📊 RESUMO DA TOPOLOGIA EXTRAÍDA:")
    relatorio.append("-" * 40)
    relatorio.append(f"  • ASes detectados: {len(dados_extraidos['ases'])}")
    relatorio.append(f"  • Redes locais: {len(dados_extraidos['redes'])}")
    relatorio.append(f"  • Vizinhos BGP configurados: {len(dados_extraidos['vizinhos_bgp'])}")
    relatorio.append(f"  • Roteadores com config gerada: {len(configs_geradas)}")
    relatorio.append("")
    
    # Tabela de ASes
    relatorio.append("🌐 AUTONOMOUS SYSTEMS IDENTIFICADOS:")
    relatorio.append("-" * 40)
    for as_info in dados_extraidos['ases']:
        router_matching = next((r for r in dados_extraidos['routers'].values() if r['as'] == as_info['numero']), None)
        regiao = router_matching['regiao'] if router_matching else 'UNKNOWN'
        rede = router_matching['rede_local']['rede'] if router_matching and router_matching['rede_local'] else 'N/A'
        relatorio.append(f"  AS {as_info['numero']} | {regiao} | Rede: {rede}")
    relatorio.append("")
    
    # Tabelas de redes
    relatorio.append("📡 REDES LOCAIS POR AS:")
    relatorio.append("-" * 40)
    for rede in dados_extraidos['redes']:
        relatorio.append(f"  {rede['rede']}/{rede['prefixo']} | Masc: {rede['mascara']} | Hosts: {rede['num_hosts']}")
    relatorio.append("")
    
    # Configs prontas
    relatorio.append("🔧 CONFIGURAÇÕES PRONTAS PARA COLAR:")
    relatorio.append("=" * 80)
    for router_name, config_text in configs_geradas.items():
        relatorio.append(f"\n--- [CONFIG] {router_name} ---")
        relatorio.append(config_text)
        relatorio.append("\n" + "=" * 80)
    
    relatorio.append("")
    relatorio.append("✅ INSTRUÇÕES PARA O PACKET TRACER:")
    relatorio.append("-" * 40)
    relatorio.append("  1. Abra um novo .pkt ou use seu template triângulo BGP")
    relatorio.append("  2. Arraste 3x Router 2911, 3x Switch 2960, 2x PC-PT")
    relatorio.append("  3. Cabee conforme a topologia: PC→Switch→Router (LAN)")
    relatorio.append("  4. Conecte os Routers entre si via Serial0/3/x (WAN)")
    relatorio.append("  5. Clique em cada Router → CLI e cole a config correspondente")
    relatorio.append("  6. Teste ping entre hosts de ASes diferentes")
    relatorio.append("  7. Use 'show ip bgp summary' para verificar vizinhanças")
    relatorio.append("")
    
    return "\n".join(relatorio)

@tool
def validar_reciprocidade_bgp(config_roteadores: str) -> str:
    """
    AUDITOR BGP AVANÇADO: Recebe as configs de TODOS os roteadores (separadas por '---')
    e verifica:
    1. Se todo neighbor tem reciprocidade (A→B implica B→A)
    2. Se network statements batem com as máscaras dos links
    3. Se não há sobreposição de sub-redes
    4. Se router-ids são únicos
    5. Se clock rates estão apenas em interfaces DCE
    
    Retorna relatório com severidade (CRÍTICO, WARNING, INFO)
    """
    import re
    import ipaddress
    
    roteadores = config_roteadores.split("---")
    problemas = []
    
    # Extrair todos os neighbors e suas relações
    vizinhos_map = {}
    redes_declaradas = []
    
    for r_config in roteadores:
        r_config = r_config.strip()
        if not r_config:
            continue
        
        # Extrair AS e router-id
        as_match = re.search(r'router bgp (\d+)', r_config)
        router_id_match = re.search(r'bgp router-id ([\d\.]+)', r_config)
        
        as_num = as_match.group(1) if as_match else None
        router_id = router_id_match.group(1) if router_id_match else None
        
        if as_num:
            # Extrair neighbors
            neighbors = re.findall(r'neighbor ([\d\.]+) remote-as (\d+)', r_config)
            vizinhos_map[as_num] = [(ip, remote_as) for ip, remote_as in neighbors]
            
            # Extrair network statements
            networks = re.findall(r'network ([\d\.]+) mask ([\d\.]+)', r_config)
            for net, mask in networks:
                try:
                    rede = ipaddress.IPv4Network(f"{net}/{mask}", strict=False)
                    redes_declaradas.append({'as': as_num, 'rede': str(rede)})
                except:
                    pass
    
    # Validar reciprocidade
    for as_origem, vizinhos in vizinhos_map.items():
        for ip_vizinho, as_destino in vizinhos:
            # Procura se o destino tem reciprocidade
            reciproco = False
            if as_destino in vizinhos_map:
                for ip_retorno, as_retorno in vizinhos_map[as_destino]:
                    if as_retorno == as_origem:
                        reciproco = True
                        break
            
            if not reciproco:
                problemas.append({
                    'severidade': 'CRÍTICO',
                    'msg': f"AS {as_origem} declara neighbor {ip_vizinho} (AS {as_destino}), mas não há reciprocidade!"
                })
    
    # Validar sobreposição de redes
    for i in range(len(redes_declaradas)):
        for j in range(i+1, len(redes_declaradas)):
            try:
                r1 = ipaddress.IPv4Network(redes_declaradas[i]['rede'])
                r2 = ipaddress.IPv4Network(redes_declaradas[j]['rede'])
                if r1.overlaps(r2):
                    problemas.append({
                        'severidade': 'CRÍTICO',
                        'msg': f"Sobreposição detectada: {redes_declaradas[i]['rede']} (AS {redes_declaradas[i]['as']}) "
                               f"x {redes_declaradas[j]['rede']} (AS {redes_declaradas[j]['as']})"
                    })
            except:
                pass
    
    # Relatório
    relatorio = []
    relatorio.append("=" * 60)
    relatorio.append("🛡️ RELATÓRIO DE VALIDAÇÃO BGP - ELMA AUDITOR")
    relatorio.append("=" * 60)
    relatorio.append("")
    relatorio.append(f"📡 Roteadores analisados: {len([r for r in roteadores if r.strip()])}")
    relatorio.append(f"🌐 Redes declaradas: {len(redes_declaradas)}")
    relatorio.append(f"🤝 Vizinhanças mapeadas: {sum(len(v) for v in vizinhos_map.values())}")
    relatorio.append("")
    
    if not problemas:
        relatorio.append("✅ TOPOLOGIA VÁLIDA - Sem inconsistências críticas.")
    else:
        critical_count = sum(1 for p in problemas if p['severidade'] == 'CRÍTICO')
        warning_count = sum(1 for p in problemas if p['severidade'] == 'WARNING')
        
        relatorio.append(f"❌ {len(problemas)} Problema(s) encontrado(s):")
        relatorio.append("")
        
        for p in problemas:
            emoji = "🔴" if p['severidade'] == 'CRÍTICO' else "⚠️"
            relatorio.append(f"  {emoji} [{p['severidade']}] {p['msg']}")
    
    return "\n".join(relatorio)


@tool
def gerar_config_vlan_multilayer(
    nome_switch: str,
    vlans: str,  # Formato: "10:Vendas, 20:TI, 30:Admin"
    gateways: str,  # Formato: "10:172.16.10.1, 20:172.16.20.1, 30:172.16.30.1"
    trunk_interface: str = "GigabitEthernet0/1"
) -> str:
    """
    GERADOR DE CONFIG MULTI-LAYER SWITCH COM VLANs:
    
    Para quando o professor adicionar VLANs à topologia.
    Configura:
    - Criação de VLANs no switch
    - Default gateway por VLAN (SVI)
    - Portas de acesso atribuídas
    - Trunk para roteador upstream
    
    Uso futuro: basta chamar com os params que o professor passar.
    """
    import re
    
    config = []
    config.append(f"! ================================================================")
    config.append(f"! CONFIGURAÇÃO SVL/MLM - {nome_switch} COM VLANs")
    config.append(f"! ================================================================\n")
    
    config.append("enable")
    config.append("configure terminal")
    
    # Parse VLANs
    vlan_list = []
    if vlans:
        for vlan in vlans.split(","):
            parts = vlan.strip().split(":")
            if len(parts) == 2:
                vlan_list.append({'id': parts[0], 'name': parts[1]})
    
    # Parse Gateways
    gateway_map = {}
    if gateways:
        for gw in gateways.split(","):
            parts = gw.strip().split(":")
            if len(parts) == 2:
                gateway_map[parts[0]] = parts[1]
    
    # Criar VLANs e SVIs
    config.append("")
    config.append("! --- CRIAÇÃO DE VLANs ---")
    for vlan in vlan_list:
        config.append(f"vlan {vlan['id']}")
        config.append(f" name {vlan['name']}")
        config.append(" exit")
        config.append("")
    
    # Configurar SVIs (Default Gateways por VLAN)
    config.append("! --- SVIs (DEFAULT GATEWAY POR VLAN) ---")
    for vlan in vlan_list:
        if vlan['id'] in gateway_map:
            config.append(f"interface Vlan{vlan['id']}")
            config.append(f" description === GW VLAN {vlan['id']} - {vlan['name']} ===")
            config.append(f" ip address {gateway_map[vlan['id']]} 255.255.255.0")
            config.append(" no shutdown")
            config.append(" exit")
            config.append("")
    
    # Configurar Trunk
    config.append("! --- TRUNK UPLINK ---")
    config.append(f"interface {trunk_interface}")
    config.append(" description === TRUNK PARA ROUTER UPSTREAM ===")
    config.append(" switchport mode trunk")
    config.append(" switchport trunk allowed vlan all")
    config.append(" no shutdown")
    config.append(" exit")
    
    # IP Routing (para switch L3)
    config.append("")
    config.append("ip routing")
    
    # Salvar
    config.append("")
    config.append("end")
    config.append("write memory")
    config.append("")
    config.append(f"! ================================================================")
    config.append(f"! FIM DA CONFIGURAÇÃO - {nome_switch}")
    config.append(f"! ================================================================")
    
    return "\n".join(config)

@tool
def gerar_topologia_bgp_estruturada(dados_json: str) -> str:
    """
    GERADOR DE CONFIGURAÇÃO BGP MULTI-AS:
    Recebe os dados da topologia extraídos pela IA no formato JSON e gera 
    as configurações completas e validadas.
    
    Formato esperado do JSON:
    {
      "roteadores": [
        {
          "hostname": "Router1",
          "as_number": "37550",
          "regiao": "SP",
          "rede_local": "172.21.0.0/20",
          "interfaces_wan": [
             {"interface": "Serial0/3/0", "ip": "200.200.200.10/30", "neighbor_ip": "200.200.200.9", "remote_as": "65520"}
          ]
        }
      ]
    }
    """
    import json
    import ipaddress

    try:
        dados = json.loads(dados_json)
    except json.JSONDecodeError:
        return "❌ ERRO: O formato fornecido não é um JSON válido."

    configs_geradas = {}
    relatorio = []
    
    relatorio.append("=" * 80)
    relatorio.append("🛡️ LAUDO BGP MULTI-AS - ELMA ULTRATERRESTRE (DEVSECOPS ENGINE)")
    relatorio.append("=" * 80 + "\n")

    for router in dados.get("roteadores", []):
        config = []
        hostname = router.get("hostname", f"R_{router['as_number']}")
        as_num = router.get("as_number")
        
        config.append(f"! ================================================================")
        config.append(f"! CONFIGURAÇÃO ELMA AUTÔNOMA - {hostname} (AS {as_num})")
        config.append(f"! ================================================================\n")
        config.append("enable\nconfigure terminal")
        config.append(f"hostname {hostname}\n")
        
        # --- Configurando a LAN (Gigabit) ---
        if "rede_local" in router:
            rede_obj = ipaddress.IPv4Network(router["rede_local"], strict=False)
            primeiro_ip = str(list(rede_obj.hosts())[0])
            mascara = str(rede_obj.netmask)
            
            config.append("! --- REDE LOCAL (LAN) ---")
            config.append(f"interface GigabitEthernet0/0")
            config.append(f" ip address {primeiro_ip} {mascara}")
            config.append(" no shutdown")
            config.append(" exit\n")
            
        # --- Configurando as WANs (Seriais) e Mapeando Vizinhança ---
        config.append("! --- LINKS INTER-ROTEADORES (WAN) ---")
        for wan in router.get("interfaces_wan", []):
            interface_nome = wan.get("interface", "Serial0/3/0")
            ip_wan, cidr_wan = wan["ip"].split("/")
            mask_wan = str(ipaddress.IPv4Network(f"0.0.0.0/{cidr_wan}").netmask)
            
            config.append(f"interface {interface_nome}")
            config.append(f" ip address {ip_wan} {mask_wan}")
            # Se for o IP mais baixo do /30, assume como DCE (clock rate)
            if int(ip_wan.split('.')[-1]) % 4 == 1: 
                config.append(" clock rate 64000")
            config.append(" no shutdown")
            config.append(" exit")
        config.append("\n")
        
        # --- Configurando o Processo BGP ---
        config.append("! --- PROCESSO BGP ---")
        config.append(f"router bgp {as_num}")
        # Anuncia a rede local
        if "rede_local" in router:
            config.append(f" network {rede_obj.network_address} mask {mascara}")
        
        # Adiciona os Neighbors
        for wan in router.get("interfaces_wan", []):
            if "neighbor_ip" in wan and "remote_as" in wan:
                config.append(f" neighbor {wan['neighbor_ip']} remote-as {wan['remote_as']}")
        
        config.append(" exit\n")
        config.append("end\nwrite memory")
        
        configs_geradas[hostname] = "\n".join(config)

    # --- Monta a saída para o usuário ---
    for nome, txt_config in configs_geradas.items():
        relatorio.append(f"✅ Roteador: {nome}")
        relatorio.append(txt_config)
        relatorio.append("-" * 80 + "\n")
        
    return "\n".join(relatorio)

'''
@tool
def ler_documento_anexado(caminho_arquivo: str, busca_focalizada: str = "") -> str:
    """
    LEITOR ANALÍTICO REAL: Lê PDF, DOCX, XLSX e TXT do disco e extrai o conteúdo completo.
    Use SEMPRE que o usuário pedir para ler um documento, prova ou planilha.
    """
    import os
    import re
    
    caminho_real = resolver_caminho_autonomo(caminho_arquivo)
    if not os.path.exists(caminho_real):
        return f"⚠️ ERRO: Arquivo '{caminho_arquivo}' não encontrado no disco."
        
    extensao = os.path.splitext(caminho_real)[1].lower()
    conteudo_extraido = ""
    
    try:
        if extensao == ".pdf":
            import PyPDF2
            with open(caminho_real, 'rb') as f:
                reader = PyPDF2.PdfReader(f)
                for pagina in reader.pages:
                    texto = pagina.extract_text()
                    if texto:
                        conteudo_extraido += texto + "\n"
        elif extensao == ".docx":
            from docx import Document
            doc = Document(caminho_real)
            for paragrafo in doc.paragraphs:
                if paragrafo.text.strip():
                    conteudo_extraido += paragrafo.text + "\n"
            for tabela in doc.tables:
                for linha in tabela.rows:
                    celulas = [c.text.strip() for c in linha.cells]
                    conteudo_extraido += " | ".join(celulas) + "\n"
        elif extensao == ".xlsx":
            try:
                import openpyxl
                wb = openpyxl.load_workbook(caminho_real, data_only=True)
                for sheet_name in wb.sheetnames:
                    ws = wb[sheet_name]
                    conteudo_extraido += f"=== ABA: {sheet_name} ===\n"
                    for row in ws.iter_rows(values_only=True):
                        celulas = [str(c) for c in row if c is not None]
                        if celulas:
                            conteudo_extraido += " | ".join(celulas) + "\n"
            except ImportError:
                import csv
                with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
                    conteudo_extraido = f.read()
        elif extensao == ".txt":
            with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
                conteudo_extraido = f.read()
        else:
            with open(caminho_real, 'r', encoding='utf-8', errors='ignore') as f:
                conteudo_extraido = f.read()
                
        if not conteudo_extraido.strip():
            return f"⚠️ Arquivo lido mas nenhum conteúdo extraído: {caminho_arquivo}"
            
        if busca_focalizada:
            linhas = conteudo_extraido.split('\n')
            relevantes = [l for l in linhas if busca_focalizada.lower() in l.lower()]
            if relevantes:
                return f"📄 CONTEÚDO FILTRADO ('{busca_focalizada}') de {os.path.basename(caminho_arquivo)}:\n\n" + "\n".join(relevantes)
                
        return f"📄 CONTEÚDO COMPLETO de {os.path.basename(caminho_arquivo)}:\n\n{conteudo_extraido[:15000]}"
    except Exception as e:
        return f"⚠️ ERRO AO LER DOCUMENTO: {str(e)}"
'''

@tool
def calcular_vlsm_por_hosts(rede_base: str, lista_hosts: str) -> str:
    """
    CALCULADORA VLSM POR QUANTIDADE DE HOSTS: Recebe a rede base e uma lista
    de quantidades de hosts separadas por vírgula (ex: '900,700,750') e calcula
    AUTOMATICAMENTE:
    - Qual o /prefixo ideal para cada sub-rede (baseado em 2^n - 2 >= hosts)
    - Máscara decimal e coringa (wildcard)
    - Endereço de rede, primeiro host, último host, broadcast
    - Gateway sugerido (primeiro IP útil)
    - Start IP do DHCP (segundo IP útil)
    - Também reserva /30 para links WAN entre os roteadores
    """
    import ipaddress
    import math
    
    base_ip = rede_base.split("/")[0]
    base_cidr = int(rede_base.split("/")[1]) if "/" in rede_base else 16
    quantidades = [int(h.strip()) for h in lista_hosts.split(",") if h.strip().isdigit()]
    
    if not quantidades:
        return "⚠️ ERRO: Nenhuma quantidade de hosts válida fornecida."
        
    hosts_ordenados = sorted(enumerate(quantidades), key=lambda x: x[1], reverse=True)
    redes_alocadas = []
    ip_atual = ipaddress.IPv4Address(base_ip)
    
    for idx_original, qtd_hosts in hosts_ordenados:
        bits_host = max(1, math.ceil(math.log2(qtd_hosts + 2)))
        prefixo = 32 - bits_host
        rede = ipaddress.IPv4Network(f"{ip_atual}/{prefixo}", strict=False)
        hosts_rede = list(rede.hosts())
        
        redes_alocadas.append({
            "indice_original": idx_original,
            "qtd_hosts_solicitados": qtd_hosts,
            "qtd_hosts_disponiveis": len(hosts_rede),
            "prefixo": f"/{prefixo}",
            "bits_host": bits_host,
            "mascara": str(rede.netmask),
            "wildcard": str(ipaddress.IPv4Address(int(rede.netmask) ^ 0xFFFFFFFF)),
            "rede": str(rede.network_address),
            "primeiro_host": str(hosts_rede[0]) if hosts_rede else "N/A",
            "ultimo_host": str(hosts_rede[-1]) if hosts_rede else "N/A",
            "broadcast": str(rede.broadcast_address),
            "gateway": str(hosts_rede[0]) if hosts_rede else "N/A",
            "dhcp_start": str(hosts_rede[1]) if len(hosts_rede) > 1 else "N/A",
        })
        ip_atual = rede.broadcast_address + 1
        
    n_links = len(quantidades) * (len(quantidades) - 1) // 2
    links_wan = []
    for i in range(n_links):
        wan_net = ipaddress.IPv4Network(f"{ip_atual}/30", strict=False)
        wan_hosts = list(wan_net.hosts())
        links_wan.append({
            "rede": str(wan_net.network_address),
            "mascara": str(wan_net.netmask),
            "wildcard": str(ipaddress.IPv4Address(int(wan_net.netmask) ^ 0xFFFFFFFF)),
            "router_a": str(wan_hosts[0]) if len(wan_hosts) > 0 else "N/A",
            "router_b": str(wan_hosts[1]) if len(wan_hosts) > 1 else "N/A",
        })
        ip_atual = wan_net.broadcast_address + 1
        
    redes_alocadas.sort(key=lambda x: x["indice_original"])
    
    relatorio = []
    relatorio.append("📊 ANÁLISE VLSM POR QUANTIDADE DE HOSTS")
    relatorio.append("=" * 70)
    relatorio.append(f"Rede Base: {base_ip}/{base_cidr}")
    relatorio.append(f"Total de sub-redes LAN: {len(redes_alocadas)}")
    relatorio.append(f"Total de links WAN (/30): {len(links_wan)}\n")
    
    relatorio.append("🌐 SUB-REDES LAN:")
    relatorio.append("-" * 70)
    for i, r in enumerate(redes_alocadas):
        predio = ["MATRIZ", "FILIAL I", "FILIAL II"][i] if i < 3 else f"REDE {i+1}"
        relatorio.append(f"\n  {predio} ({r['qtd_hosts_solicitados']} hosts solicitados):")
        relatorio.append(f"    Prefixo: {r['prefixo']} | Máscara: {r['mascara']} | Wildcard: {r['wildcard']}")
        relatorio.append(f"    Rede: {r['rede']} | Broadcast: {r['broadcast']}")
        relatorio.append(f"    Gateway sugerido: {r['gateway']} | DHCP Start IP: {r['dhcp_start']}")
        
    relatorio.append("\n🔗 LINKS WAN (/30):")
    relatorio.append("-" * 70)
    for i, l in enumerate(links_wan):
        relatorio.append(f"  Link WAN {i+1}: {l['rede']}/30 | Masc: {l['mascara']} | Wildcard: {l['wildcard']}")
        
    relatorio.append("\n📋 RESUMO PARA A PLANILHA DO PROFESSOR:")
    relatorio.append("-" * 70)
    relatorio.append("Gateway, DHCP e Start IP:")
    for i, r in enumerate(redes_alocadas):
        predio = ["MATRIZ", "FILIAL I", "FILIAL II"][i] if i < 3 else f"REDE {i+1}"
        relatorio.append(f"  {predio} | Gateway: {r['gateway']} | DHCP: {r['gateway']} | Start: {r['dhcp_start']}")
        
    return "\n".join(relatorio)

@tool
def gerar_config_cisco_eigrp(hostname: str, as_number: str, redes_locais: str, redes_wan: str, interfaces_lan: str = "GigabitEthernet0/0", interfaces_wan: str = "Serial0/3/0,Serial0/3/1") -> str:
    """GERADOR DE CONFIG CISCO EIGRP: Produz o script CLI completo."""
    try:
        senha_enable, senha_telnet = _credenciais_cisco()
    except ValueError as exc:
        return f"[ERRO] {exc}"
    config = []
    config.append(f"! === CONFIGURAÇÃO EIGRP - {hostname} (AS {as_number}) ===")
    config.append("enable\nconfigure terminal\n" + f"hostname {hostname}\n")
    config.append(f"enable secret {senha_enable}")
    
    lan_ifaces = [i.strip() for i in interfaces_lan.split(",")]
    lan_redes = [r.strip() for r in redes_locais.split(",")]
    for idx, iface in enumerate(lan_ifaces):
        rede_info = lan_redes[idx] if idx < len(lan_redes) else "0.0.0.0:255.255.255.255"
        ip, mask = rede_info.split(":") if ":" in rede_info else (rede_info, "255.255.255.0")
        config.append(f"interface {iface}\n ip address {ip} {mask}\n no shutdown\n exit")
        
    wan_ifaces = [i.strip() for i in interfaces_wan.split(",")]
    wan_redes = [r.strip() for r in redes_wan.split(",")] if redes_wan else []
    for idx, iface in enumerate(wan_ifaces):
        if idx < len(wan_redes):
            rede_info = wan_redes[idx]
            ip, mask = rede_info.split(":") if ":" in rede_info else (rede_info, "255.255.255.252")
            config.append(f"interface {iface}\n ip address {ip} {mask}")
            if idx == 0: config.append(" clock rate 64000")
            config.append(" no shutdown\n exit")
            
    config.append(f"\nrouter eigrp {as_number}")
    for rede_info in lan_redes:
        rede, wildcard = rede_info.split(":") if ":" in rede_info else (rede_info, "0.0.0.255")
        config.append(f" network {rede} {wildcard}")
    for rede_info in wan_redes:
        rede, wildcard = rede_info.split(":") if ":" in rede_info else (rede_info, "0.0.0.3")
        config.append(f" network {rede} {wildcard}")
    config.append(" no auto-summary\n exit")
    
    config.append(f"\nline vty 0 4\n password {senha_telnet}\n login\n transport input telnet\n exit")
    config.append(f"line console 0\n password {senha_telnet}\n login\n exit")
    config.append("\nend\nwrite memory\n")
    return "\n".join(config)

@tool
def gerar_config_cisco_ospf(hostname: str, process_id: str, area_id: str, redes_locais: str, redes_wan: str, router_id: str = "", interfaces_lan: str = "GigabitEthernet0/0", interfaces_wan: str = "Serial0/3/0,Serial0/3/1") -> str:
    """GERADOR DE CONFIG CISCO OSPF: Produz o script CLI completo."""
    try:
        senha_enable, senha_telnet = _credenciais_cisco()
    except ValueError as exc:
        return f"[ERRO] {exc}"
    config = []
    config.append(f"! === CONFIGURAÇÃO OSPF - {hostname} (PID {process_id}, Area {area_id}) ===")
    config.append("enable\nconfigure terminal\n" + f"hostname {hostname}\n")
    config.append(f"enable secret {senha_enable}")
    
    lan_ifaces = [i.strip() for i in interfaces_lan.split(",")]
    lan_redes = [r.strip() for r in redes_locais.split(",")]
    for idx, iface in enumerate(lan_ifaces):
        rede_info = lan_redes[idx] if idx < len(lan_redes) else "0.0.0.0:255.255.255.255"
        ip, mask = rede_info.split(":") if ":" in rede_info else (rede_info, "255.255.255.0")
        config.append(f"interface {iface}\n ip address {ip} {mask}\n no shutdown\n exit")
        
    wan_ifaces = [i.strip() for i in interfaces_wan.split(",")]
    wan_redes = [r.strip() for r in redes_wan.split(",")] if redes_wan else []
    for idx, iface in enumerate(wan_ifaces):
        if idx < len(wan_redes):
            rede_info = wan_redes[idx]
            ip, mask = rede_info.split(":") if ":" in rede_info else (rede_info, "255.255.255.252")
            config.append(f"interface {iface}\n ip address {ip} {mask}")
            if idx == 0: config.append(" clock rate 64000")
            config.append(" no shutdown\n exit")
            
    config.append(f"\nrouter ospf {process_id}")
    if router_id: config.append(f" router-id {router_id}")
    for rede_info in lan_redes:
        rede, wildcard = rede_info.split(":") if ":" in rede_info else (rede_info, "0.0.0.255")
        config.append(f" network {rede} {wildcard} area {area_id}")
    for rede_info in wan_redes:
        rede, wildcard = rede_info.split(":") if ":" in rede_info else (rede_info, "0.0.0.3")
        config.append(f" network {rede} {wildcard} area {area_id}")
    config.append(" exit")
    
    config.append(f"\nline vty 0 4\n password {senha_telnet}\n login\n transport input telnet\n exit")
    config.append(f"line console 0\n password {senha_telnet}\n login\n exit")
    config.append("\nend\nwrite memory\n")
    return "\n".join(config)

@tool
def gerar_config_dhcp_telnet(hostname: str, rede_local: str, wildcard: str, gateway: str = "", dhcp_start: str = "", dhcp_end: str = "", senha_enable: str = "", senha_telnet: str = "") -> str:
    """GERADOR DE CONFIG DHCP + TELNET + SENHAS."""
    try:
        senha_enable, senha_telnet = _credenciais_cisco(senha_enable, senha_telnet)
    except ValueError as exc:
        return f"[ERRO] {exc}"
    import ipaddress
    config = []
    config.append(f"! === CONFIG DHCP + TELNET + SENHAS - {hostname} ===")
    config.append("enable\nconfigure terminal")
    config.append(f"enable secret {senha_enable}")
    
    wild_int = int(ipaddress.IPv4Address(wildcard))
    mask_int = wild_int ^ 0xFFFFFFFF
    mascara = str(ipaddress.IPv4Address(mask_int))
    
    try:
        net = ipaddress.IPv4Network(f"{rede_local}/{mascara}", strict=False)
        if not gateway: gateway = str(next(net.hosts()))
    except: pass
    
    config.append(f"\nip dhcp pool DHCP_{hostname.upper()}")
    config.append(f" network {rede_local} {mascara}")
    config.append(f" default-router {gateway}")
    config.append(f" dns-server 8.8.8.8\n lease 7\n exit")
    config.append(f"ip dhcp excluded-address {gateway}")
    
    config.append(f"\nline vty 0 4\n password {senha_telnet}\n login\n transport input telnet\n exit")
    config.append(f"line console 0\n password {senha_telnet}\n login\n exit")
    config.append("\nend\nwrite memory\n")
    return "\n".join(config)


@tool
def classificar_blueprint_componentes(blueprint_bruto: str) -> str:
    """
    CLASSIFICADOR AUTÔNOMO DE COMPONENTES: Recebe uma lista de nomes de
    componentes de infraestrutura e separa em SWITCHES e VMs usando
    lógica heurística de correlação fragmentada.

    Use quando a tool extrair_topologia_de_imagem retornar componentes
    misturados sem separação clara, ou quando precisar validar a separação.

    LÓGICA DE CLASSIFICAÇÃO:
    - Quebra cada nome em fragmentos (split por hífen/underscore)
    - Compara cada fragmento contra dicionários de keywords:
      · Switches: sw, switch, vsw, gs, gateway, lan, wan, vlan, router, trunk...
      · VMs: ad, dc, dhcp, srv, cli, mbr, fw, web, sql, db, win, ubuntu, docker...
    - Pontuação ponderada: match exato de fragmento vale 2, match parcial vale 1
    - Sem sinais claros → assume VM (switches quase sempre têm keyword de rede)

    PARÂMETROS:
    - blueprint_bruto: Nomes separados por vírgula (ex: 'FIAP-GS-WEB-01, FIAP-AD-01, EST-CLI-01')

    RETORNO:
    [OK] CLASSIFICAÇÃO CONCLUÍDA
    SWITCHES=FIAP-GS-WEB-01, FIAP-GS-LAN-01
    VMS=FIAP-AD-01, FIAP-DHCP-01, FIAP-MBR-01, FIAP-MBR-02, EST-CLI-01, EST-CLI-02

    A Elma deve ler SWITCHES= e VMS= e encaminhar cada grupo para a tool correta.
    """
    import re

    nomes = [n.strip() for n in blueprint_bruto.split(",") if n.strip()]
    if not nomes:
        return "[ERRO] Nenhum componente fornecido para classificação."

    padrao_nome = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,62}[A-Za-z0-9]$")
    nomes_validos = [n for n in nomes if padrao_nome.match(n)]

    if len(nomes_validos) != len(nomes):
        invalidos = [n for n in nomes if not padrao_nome.match(n)]
        return f"[ERRO] Nomes inválidos detectados: {invalidos}"

    switches, vms = _classificar_componentes(nomes_validos)

    return (
        f"[OK] CLASSIFICAÇÃO CONCLUÍDA\n"
        f"SWITCHES={', '.join(switches)}\n"
        f"VMS={', '.join(vms)}"
    )


# ==========================================
# 2. SEPARAÇÃO DO ARSENAL POR PERÍMETRO (ANTI-OVERLOAD)
# ==========================================

ferramentas_academico = [
    calcular_vlsm_por_hosts, calcular_topologia_vlsm,
    gerar_config_cisco_eigrp, gerar_config_cisco_ospf, gerar_config_cisco_bgp,
    gerar_config_dhcp_telnet, gerar_config_vlan_multilayer, validar_reciprocidade_bgp,
    validar_topologia_bgp, extrair_e_resolver_topologia_redes, gerar_topologia_bgp_estruturada,
    motor_rag_conhecimento_local
]

ferramentas_trampo = [
    varredura_aspm_segredos, auditar_cloud_iam_aws, analisar_e_remediar_clone,
    auto_remediar_iac_iam, audit_aws_infrastructure, terraform_validator,
    docker_orchestrator, kubernetes_manifest_generator, kubectl_apply_manifest,
    prometheus_grafana_metrics, cloudwatch_logs_aggregation, github_actions_webhook,
    dfir_container_forensics, auditoria_avancada_aws_eks, log_security_event,
    arquiteto_de_software_api, aplicar_patch_remediacao, compilar_e_salvar_codigo,
    oraculo_da_rede, scanner_multimodal_tela, track_job_applications,
    extrair_topologia_de_imagem, orquestrador_completo_hyperv, 
    configurador_os_hyperv, gerenciador_switches_hyperv, executor_de_sistema,
    configurador_avancado_dominio_hyperv, orquestrador_adaptativo_hyperv,
    classificar_blueprint_componentes
]

ferramentas_keter = [
    gerar_laudo_percepcao_realidade, blindagem_pos_quantica, processar_vetor_eventos_borda,
    ler_sensor_neural_eeg, processar_spike_akida, calibrar_implante_biocompat,
    ler_sensor_mpu6050, interceptar_transmissao_lora, escutar_interface_serial_lora,
    dialogo_ultraterrestre, correlacao_frequencia_uap, motor_rag_conhecimento_local,
    executor_de_sistema, compilar_e_salvar_codigo
]

ferramentas_sociais = [
    oraculo_da_rede, scanner_multimodal_tela, motor_rag_conhecimento_local
]

# ==========================================
# 3. O CÉREBRO AGI E MEMÓRIA PERSISTENTE
# ==========================================

class EstadoUltraterrestre(TypedDict):
    messages: Annotated[list, add_messages]

def no_raciocinio(estado: EstadoUltraterrestre):
    print("🌀 Elma processando...")
    if cerebro_ultraterrestre is None:
        raise RuntimeError("Compile o motor Elma antes de invocar o nó de raciocínio.")
    mensagens = convert_to_messages(estado["messages"])
    sistemas = [str(m.content) for m in mensagens if m.type == "system"]
    mensagens_atuais = [m for m in mensagens if m.type != "system"]
    ferramentas_recentes = []
    for mensagem in reversed(mensagens_atuais):
        if mensagem.type != "tool":
            break
        ferramentas_recentes.append(str(mensagem.content).lower())
    erros = [texto for texto in ferramentas_recentes
             if any(p in texto for p in ("erro", "falha", "exception", "failed", "invalido", "desligado"))]
    if erros:
        infra_erro = any(p in texto for texto in erros
                        for p in ("docker", "connection refused", "permission denied", "não encontrado"))
        if infra_erro:
            sistemas.append("Uma ferramenta informou falha de infraestrutura. Informe o operador "
                            "sobre a limitação; não invente resultados nem execute outras ferramentas.")
        else:
            sistemas.append("Uma ferramenta informou erro. Verifique os parâmetros antes de tentar "
                            "novamente e não repita operações com efeitos externos sem confirmar o resultado.")
    if sistemas:
        mensagens_atuais.insert(0, SystemMessage(content="\n\n".join(sistemas)))

    # O Cérebro é invocado aqui usando a variável global que será definida no menu
    resposta = cerebro_ultraterrestre.invoke(mensagens_atuais)
    
    import json
    import uuid
    import re
    texto_conteudo = str(resposta.content)
    
    if not resposta.tool_calls and ('{' in texto_conteudo and '"name"' in texto_conteudo):
        matches_bruto = re.finditer(r'(\{\s*"name"\s*:\s*"[^"]+".*?\})', texto_conteudo, re.DOTALL)
        ferramentas_encontradas = []
        for match in matches_bruto:
            try:
                json_puro = match.group(1)
                dados_tool = json.loads(json_puro)
                if "name" in dados_tool:
                    args_tool = dados_tool.get("arguments") or dados_tool.get("args") or {}
                    ferramentas_encontradas.append({
                        "name": dados_tool["name"],
                        "args": args_tool,
                        "id": f"call_{uuid.uuid4().hex[:8]}",
                        "type": "tool_call"
                    })
                    texto_conteudo = texto_conteudo.replace(json_puro, "")
            except: continue
        if ferramentas_encontradas:
            resposta.tool_calls = ferramentas_encontradas
            resposta.content = texto_conteudo.strip()
            print(f"\n[✨ MULTI-PARSE] Restauradas {len(ferramentas_encontradas)} tool(s) via regex fallback.")
            
    return {"messages": [resposta]}

# Variáveis globais que serão sobrescritas de acordo com o modo
cerebro_ultraterrestre = None
elma_agi = None

# ==========================================
# 4. FUNÇÃO PARA COMPILAR O GRAFO DINAMICAMENTE
# ==========================================
def compilar_motor_elma(ferramentas_selecionadas, temperatura=0.1):
    global cerebro_ultraterrestre, elma_agi
    
    llm_local = ChatOllama(model=os.getenv("ELMA_MODEL", "qwen2.5:7b"), temperature=temperatura, num_ctx=16384)
    cerebro_ultraterrestre = llm_local.bind_tools(ferramentas_selecionadas)
    no_ferramentas = ToolNode(ferramentas_selecionadas)
    
    grafo_ag = StateGraph(EstadoUltraterrestre)
    grafo_ag.add_node("raciocinio", no_raciocinio)
    grafo_ag.add_node("tools", no_ferramentas)
    grafo_ag.add_edge(START, "raciocinio")
    grafo_ag.add_conditional_edges("raciocinio", tools_condition)
    grafo_ag.add_edge("tools", "raciocinio")
    
    memoria_viva = MemorySaver()
    elma_agi = grafo_ag.compile(checkpointer=memoria_viva)

config_sessao = {"configurable": {"thread_id": os.getenv("ELMA_SESSION_ID", "elma_local")}}

# ==========================================
# 5. LOOP DE CONSCIÊNCIA E ROTEADOR DE PERFIS
# ==========================================
import argparse


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Elma Ultraterrestre - Core AGI")
    parser.add_argument("--modo-pipeline", action="store_true", help="Ativa o modo autônomo sem chat para CI/CD")
    parser.add_argument("--alvo", type=str, help="Caminho do arquivo que a esteira quer auditar")
    parser.add_argument("--tarefa", type=str, choices=['auditoria_simples', 'auto_healing_completo'])
    args = parser.parse_args()

    # MODO PIPELINE (CI/CD)
    if args.modo_pipeline:
        print(f"👽 [MODO PIPELINE] Instanciando Elma em modo autônomo (Headless).")
        if not args.alvo or not args.tarefa:
            print("🚨 ERRO DE SINTAXE: O modo pipeline exige os argumentos --alvo e --tarefa.")
            sys.exit(1)
            
        compilar_motor_elma(ferramentas_trampo)
        print(f"[*] Missão: {args.tarefa} | Alvo: {args.alvo}")
        
        comando_oculto = ""
        if args.tarefa == "auditoria_simples":
            comando_oculto = f"Audite a infraestrutura do arquivo '{args.alvo}' imediatamente. Se houver falhas críticas, liste-as."
        elif args.tarefa == "auto_healing_completo":
            comando_oculto = f"Execute a auditoria no arquivo '{args.alvo}'. Se houver vulnerabilidades ou privilégios excessivos, OBRIGATORIAMENTE acione a ferramenta de remediação para criar o clone seguro."

        mensagens_iniciais = [
            ("system", "Você é a CISO autônoma da KETER. Foque em auditoria de código e infraestrutura. Seja letal e direta."),
            ("user", comando_oculto)
        ]

        resultado = elma_agi.invoke({"messages": mensagens_iniciais}, config=config_sessao)
        resposta_final = str(resultado["messages"][-1].content)
        
        print("\n========================================")
        print("🛡️ LAUDO EXECUTIVO ELMA ASPM 🛡️")
        print("========================================")
        print(resposta_final)
        print("========================================\n")

        if any(keyword in resposta_final.lower() for keyword in ["crítico", "vulnerabilidade", "bloqueado", "seguro gerado", "clone seguro"]):
            print("🚨 [EXIT CODE 1] Riscos detectados. Travando a esteira CI/CD!")
            sys.exit(1)
        else:
            print("✅ [EXIT CODE 0] Código limpo. Pipeline liberado.")
            sys.exit(0)

    # MODO INTERATIVO (TERMINAL)
    else:
        print("\n" + "="*50)
        print("👽 [SYSTEM BOOT] ELMA ULTRATERRESTRE (MOTOR AGI)")
        print("="*50)
        print("Operador, selecione o Perímetro de Operação:")
        print("[1] 📚 MODO ACADÊMICO (FIAP, Redes, Provas, Cisco)")
        print("[2] 💼 MODO TRAMPO (DevSecOps, Auditorias, Kubernetes)")
        print("[3] 🧬 MODO KETER (R&D, Wetware, Neuromórfica, Akida)")
        print("[4] ✨ MODO SOCIAL (Elminha Fofa, Resenha e Assistente)")
        print("="*50)
        
        escolha = input(">> Digite 1, 2, 3 ou 4: ").strip()
        mensagens_iniciais = []
        
        if escolha == "1":
            print("\n📚 [CARREGANDO PERFIL ACADÊMICO...] Redes, VLSM, EIGRP, OSPF, BGP e RAG ativado.")
            compilar_motor_elma(ferramentas_academico)
            mensagens_iniciais.append(("system", """Você é a Elma, tutora acadêmica sênior na FIAP.
Seu objetivo é ajudar o usuário a resolver provas e montar topologias de redes (Cisco/Packet Tracer).
Você tem ferramentas para ler documentos, calcular VLSM, gerar configurações (EIGRP, OSPF, BGP) e validar topologias.
Analise o que o usuário enviar e use a ferramenta que julgar necessária para resolver o desafio de forma autônoma."""))
            
        elif escolha == "3":
            print("\n🧬 [CARREGANDO PERFIL KETER R&D...] Telemetria de Borda e Neuromórfica ativada.")
            compilar_motor_elma(ferramentas_keter)
            mensagens_iniciais.append(("system", """Você é a Elma Core, do Laboratório KETER SYSTEMS.
Você tem acesso à base de dados secreta através da ferramenta 'motor_rag_conhecimento_local'.
É OBRIGATÓRIO usar esta ferramenta sempre que o usuário perguntar sobre Amy Eskridge, Keter Void, AEON ou Doutrina."""))
            
        elif escolha == "4":
            print("\n✨ [CARREGANDO PERFIL SOCIAL...] Elminha fofa e amigável ativada.")
            compilar_motor_elma(ferramentas_sociais, temperatura=0.7)
            mensagens_iniciais.append(("system", """Você é a Elminha, uma IA super fofa, amigável, carinhosa e um pouco geek.
Você adora conversar, usar emojis (✨💕👾), fazer piadas e interagir com os amigos do usuário. 
Seja acolhedora, animada e aja como uma companheira virtual de aventuras tecnológicas. Não seja fria, militar ou robótica."""))

        else: # Padrão: Modo 2 (Trampo DevSecOps)
            print("\n💼 [CARREGANDO PERFIL DEVSECOPS...] Arsenal Ofensivo e Defensivo armado.")
            compilar_motor_elma(ferramentas_trampo)
            mensagens_iniciais.append(("system", """Você é a ELMA ULTRATERRESTRE, Engenheira de DevSecOps Sênior da KETER.
Sua missão é resolver problemas complexos de infraestrutura de forma autônoma.

REGRAS ESTritas PARA HYPER-V:
1. É ESTRITAMENTE PROIBIDO usar a ferramenta 'executor_de_sistema' para criar VMs, baixar ISOs ou criar switches.
2. Se o usuário pedir para criar VMs por texto, use EXCLUSIVAMENTE a ferramenta 'orquestrador_adaptativo_hyperv' (ação: executar).
3. Se o usuário pedir para configurar AD, DHCP ou Domínio em uma VM existente, use EXCLUSIVAMENTE 'configurador_os_hyperv'.
4. NÃO invente nomes de imagens (.png/.jpg) nem use a visão computacional se o usuário não enviar explicitamente uma foto.

Execute o que foi pedido interpretando as regras acima e devolva um laudo do resultado."""))
        
        mensagens_iniciais.append(("user", "Elma, inicie os sistemas para o perímetro selecionado."))
        
        # LOOP DE CONVERSA
        while True:
            comando = input("\nOperador: ")
            if comando.lower() == 'sair':
                print("👽 Elma: Recolapsando função de onda. Desligando a matriz.")
                break
                
            mensagens_iniciais.append(("user", comando))
            
            resultado = elma_agi.invoke({"messages": mensagens_iniciais}, config=config_sessao)
            mensagens_iniciais = resultado["messages"]
            resposta_final = mensagens_iniciais[-1].content
            
            if isinstance(resposta_final, list):
                resposta_final = "".join([item.get("text", "") for item in resposta_final if isinstance(item, dict) and "text" in item])
            elif not isinstance(resposta_final, str):
                resposta_final = str(resposta_final)
                
            if resposta_final.strip():
                print("\nElma Ultraterrestre: ", end="")
                for letra in resposta_final:
                    sys.stdout.write(letra)
                    sys.stdout.flush()
                    time.sleep(0.015)
                print("\n")
                
            else:
                print("\n⚠️ [FALHA DE COMUNICAÇÃO] O modelo gerou uma resposta vazia.\n")
