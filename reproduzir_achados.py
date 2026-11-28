"""Reproduz, uma a uma, as falhas encontradas na auditoria da Entrega 4.

Executar na raiz do projeto:  python reproduzir_achados.py

Cada verificação usa dados temporários (pasta temporária, banco e chaves de teste) e
não mexe nos arquivos reais do projeto. Antes das correções as verificações mostram
[VULNERAVEL]; depois das correções, todas devem mostrar [CORRIGIDO].
"""

import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import helpdesk.autenticacao as aut
from helpdesk.autenticacao import (ErroAutenticacao, HasherScrypt, PwnedPasswords,
                                   RepositorioUsuarios, SemVerificacao, ServicoAutenticacao)
from helpdesk.chamados import ServicoChamados
from helpdesk.criptografia import RepositorioChaves
from helpdesk.superficie import LeitorNmapXml

SENHA = "uma senha bem longa 2026"
SENHA_CHAVE = b"senha da chave de teste 2026"

XML_COM_ENTIDADE = (
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY nome "ssh">]>'
    '<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="&nome;"/></port></ports></host></nmaprun>'
)


@dataclass
class Resultado:
    vulneravel: bool
    detalhe: str


class Ambiente:
    """Serviços de teste montados em uma pasta temporária."""

    def __init__(self, pasta: Path, auditoria=None):
        self.pasta = pasta
        argumentos = {"auditoria": auditoria} if auditoria is not None else {}
        self.autenticacao = ServicoAutenticacao(
            RepositorioUsuarios(pasta / "usuarios.db"),
            hasher=HasherScrypt(n=2**10), verificador=SemVerificacao(), **argumentos,
        )
        self.chaves = RepositorioChaves(pasta / "chaves")
        self.chamados = ServicoChamados(self.autenticacao, self.chaves, pasta / "chamados")

    def preparar_chamados(self):
        self.chaves.gerar(SENHA_CHAVE)
        self.autenticacao.cadastrar("alice", SENHA)


def a1_xml_com_entidades(pasta: Path) -> Resultado:
    arquivo = pasta / "entidade.xml"
    arquivo.write_text(XML_COM_ENTIDADE, encoding="utf-8")
    try:
        portas = LeitorNmapXml().ler(arquivo)
    except ValueError:
        return Resultado(False, "o leitor recusou o XML com declaração de entidade")
    return Resultado(True, f"o leitor aceitou e expandiu a entidade XML (serviço lido: {portas[0].servico!r})")


def a2_enumeracao_de_usuarios(pasta: Path) -> Resultado:
    ambiente = Ambiente(pasta)
    ambiente.autenticacao.cadastrar("alice", SENHA)

    def tentar(nome):
        try:
            ambiente.autenticacao.autenticar(nome, "senha errada qualquer")
        except ErroAutenticacao as erro:
            return str(erro)

    for _ in range(5):
        tentar("alice")
    bloqueada, inexistente = tentar("alice"), tentar("ninguem")
    detalhe = f"usuário existente e bloqueado: {bloqueada!r}; usuário inexistente: {inexistente!r}"
    return Resultado(bloqueada != inexistente, detalhe)


def a3_chamado_sem_limite_de_tamanho(pasta: Path) -> Resultado:
    ambiente = Ambiente(pasta)
    ambiente.preparar_chamados()
    try:
        saida = ambiente.chamados.abrir("alice", SENHA, "A" * (5 * 1024 * 1024), pasta / "grande.json")
    except ValueError:
        return Resultado(False, "chamado de 5 MiB recusado")
    return Resultado(True, f"chamado de 5 MiB aceito ({saida.stat().st_size // 1024} KiB gravados)")


def a4_sobrescrita_de_arquivo(pasta: Path) -> Resultado:
    ambiente = Ambiente(pasta)
    ambiente.preparar_chamados()
    alvo = pasta / "importante.txt"
    alvo.write_text("conteúdo original", encoding="utf-8")
    try:
        ambiente.chamados.abrir("alice", SENHA, "texto qualquer", alvo)
    except (ValueError, OSError):
        return Resultado(alvo.read_text(encoding="utf-8") != "conteúdo original",
                         "a gravação em arquivo existente foi recusada e o conteúdo original foi mantido")
    return Resultado(alvo.read_text(encoding="utf-8") != "conteúdo original",
                     "o arquivo existente foi sobrescrito sem aviso")


def a5_sem_auditoria(pasta: Path) -> Resultado:
    if not hasattr(aut, "AuditoriaArquivo"):
        return Resultado(True, "não há registro de login, falhas, bloqueios nem chamados")
    log = pasta / "auditoria.log"
    ambiente = Ambiente(pasta, auditoria=aut.AuditoriaArquivo(log))
    ambiente.autenticacao.cadastrar("alice", SENHA)
    ambiente.autenticacao.autenticar("alice", SENHA)
    try:
        ambiente.autenticacao.autenticar("alice", "senha errada qualquer")
    except ErroAutenticacao:
        pass
    texto = log.read_text(encoding="utf-8") if log.exists() else ""
    registrou = "login_ok" in texto and "login_falha" in texto
    vazou = SENHA in texto or "senha errada qualquer" in texto
    return Resultado(not registrou or vazou,
                     f"eventos registrados no log, sem senhas ({len(texto.splitlines())} linhas)")


def a6_esquema_de_url_sem_restricao(pasta: Path) -> Resultado:
    api = pasta / "api"
    api.mkdir()
    (api / "5BAA6").write_text("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n", encoding="ascii")
    verificador = PwnedPasswords()
    verificador.URL = api.as_uri() + "/"
    try:
        verificador.foi_vazada("password")
    except ErroAutenticacao:
        return Resultado(False, "o esquema file:// foi recusado")
    return Resultado(True, "leu um arquivo local como se fosse a API (esquema file:// aceito)")


VERIFICACOES: list[tuple[str, str, Callable[[Path], Resultado]]] = [
    ("A1", "Leitura de XML sem proteção contra entidades (superficie.py)", a1_xml_com_entidades),
    ("A2", "Enumeração de usuários pela mensagem de conta bloqueada", a2_enumeracao_de_usuarios),
    ("A3", "Chamado sem limite de tamanho", a3_chamado_sem_limite_de_tamanho),
    ("A4", "Gravação do chamado sobrescreve arquivo existente", a4_sobrescrita_de_arquivo),
    ("A5", "Falta de registro de auditoria", a5_sem_auditoria),
    ("A6", "Consulta de senhas vazadas aceita qualquer esquema de URL", a6_esquema_de_url_sem_restricao),
]


def main() -> int:
    vulneraveis = 0
    for codigo, titulo, verificacao in VERIFICACOES:
        with tempfile.TemporaryDirectory() as pasta:
            resultado = verificacao(Path(pasta))
        marca = "[VULNERAVEL]" if resultado.vulneravel else "[CORRIGIDO]  "
        vulneraveis += resultado.vulneravel
        print(f"{marca} {codigo} {titulo}\n             {resultado.detalhe}\n")
    print(f"Resumo: {vulneraveis} de {len(VERIFICACOES)} verificações ainda vulneráveis.")
    return 1 if vulneraveis else 0


if __name__ == "__main__":
    sys.exit(main())
