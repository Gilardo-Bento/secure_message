# Secure Messenger — Guia de Execução
## Visão Geral

### Este projeto implementa uma aplicação de mensageria segura multi-cliente, baseada em:

ECDHE para troca segura de chaves (sigilo perfeito)

RSA para autenticação do servidor

HKDF (TLS 1.3) para derivação de chaves

AES-128-GCM para criptografia autenticada das mensagens

A aplicação é 100% executada via terminal, sem interface gráfica.

# 📁Estrutura do Projeto
secure-messenger/
│
├── server/
│   ├── server.py
│   ├── crypto.py
│   ├── generate_keys.py
│   └── certs/
│       ├── server_key.pem
│       └── server_cert.pem
│
├── client/
│   ├── client.py
│   └── crypto.py
│
├── requirements.txt
└── README.md

Requisitos

- Python 3.10 ou superior

- Sistema operacional: Windows, Linux ou macOS

- Biblioteca cryptography

## 📦 Instalação das Dependências

No diretório raiz do projeto:

python -m venv venv


Ative o ambiente virtual:

Windows

venv\Scripts\activate


Linux / macOS

source venv/bin/activate


### Instale as dependências:

pip install -r requirements.txt

Geração das Chaves do Servidor

Entre na pasta do servidor:

cd server

Execute:

python generate_keys.py


✔ Isso irá gerar:

server_key.pem → chave privada RSA

server_cert.pem → certificado autoassinado

Os arquivos serão usados para autenticar o servidor durante o handshake.

🚀 Executando o Servidor

Ainda na pasta server:

python server.py


Saída esperada:

[*] Servidor escutando na porta 9000


O servidor agora está pronto para aceitar múltiplos clientes simultaneamente.

👥 Executando os Clientes

Abra um novo terminal para cada cliente.

Entre na pasta do cliente:

cd client


Execute:

python client.py


Saída esperada:

[+] Handshake completo


Cada cliente recebe automaticamente um ID único (16 bytes), exibido no servidor.

💬 Envio de Mensagens

Copie o ID do destinatário exibido no terminal do servidor
(32 caracteres hexadecimais)

No cliente remetente:

Destinatário (hex 16B): <ID_DO_DESTINATÁRIO>
Mensagem: Olá, mensagem segura!


No cliente destinatário:

[Mensagem recebida]: Olá, mensagem segura!


✔ Apenas o destinatário consegue decifrar a mensagem.

🔐 Garantias de Segurança

Confidencialidade
Mensagens cifradas com AES-128-GCM

Integridade
Tag de autenticação GCM valida cada mensagem

Autenticidade
Servidor autenticado via certificado RSA

Sigilo Perfeito (Forward Secrecy)
Chaves efêmeras ECDHE por sessão

Proteção contra Replay
Uso de seq_no monotônico por cliente



# Conclusão
Projeto desenvolvido para a disciplina de Segurança da Informação, com foco em protocolos criptográficos modernos inspirados em TLS 1.3.