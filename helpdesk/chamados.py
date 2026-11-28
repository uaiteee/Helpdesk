"""Une as Entregas 1 e 2: só usuários autenticados abrem chamados, e só analistas os leem."""

import json
from pathlib import Path

from helpdesk.autenticacao import ErroAutenticacao, ServicoAutenticacao
from helpdesk.criptografia import Analista, Cliente, Envelope, EnvelopeInvalido, RepositorioChaves

TAMANHO_MAXIMO_TEXTO = 64 * 1024      # bytes do texto do chamado
TAMANHO_MAXIMO_ARQUIVO = 128 * 1024   # bytes do arquivo JSON cifrado (texto + base64 + cabeçalho)


class AcessoNegado(ErroAutenticacao):
    """O usuário autenticado não tem permissão para a operação."""


class ServicoChamados:
    def __init__(self, autenticacao: ServicoAutenticacao, chaves: RepositorioChaves, pasta: Path):
        self.autenticacao = autenticacao
        self.chaves = chaves
        self.pasta = Path(pasta)
        self.auditoria = autenticacao.auditoria

    def abrir(self, nome: str, senha: str, texto: str, saida: Path = None) -> Path:
        """Qualquer usuário autenticado cifra um chamado com a chave pública do suporte."""
        usuario = self.autenticacao.autenticar(nome, senha)
        if len(texto.encode("utf-8")) > TAMANHO_MAXIMO_TEXTO:
            raise ValueError(f"chamado muito grande (máximo {TAMANHO_MAXIMO_TEXTO // 1024} KiB)")
        envelope = Cliente(self.chaves.carregar_publica()).cifrar(texto)
        saida = Path(saida) if saida else self.pasta / f"chamado_{envelope.cabecalho['id']}.json"
        saida.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Modo "x": nunca sobrescreve um arquivo que já existe.
            with open(saida, "x", encoding="utf-8") as destino:
                json.dump(envelope.para_dict(), destino, indent=2, ensure_ascii=False)
        except FileExistsError:
            raise ValueError(f"o arquivo {saida} já existe; nada foi sobrescrito") from None
        self.auditoria.registrar("chamado_aberto", usuario.nome, envelope.cabecalho["id"])
        return saida

    def ler(self, nome: str, senha: str, arquivo: Path, pedir_senha_chave) -> tuple[Envelope, str]:
        """Só analistas leem. `pedir_senha_chave` é chamada somente depois da autorização.

        Lança EnvelopeInvalido se o chamado foi adulterado ou está malformado.
        """
        usuario = self.autenticacao.autenticar(nome, senha)
        if usuario.perfil != "analista":
            self.auditoria.registrar("acesso_negado", usuario.nome, "leitura de chamado")
            raise AcessoNegado("apenas analistas podem ler chamados")
        arquivo = Path(arquivo)
        try:
            if arquivo.stat().st_size > TAMANHO_MAXIMO_ARQUIVO:
                raise EnvelopeInvalido("arquivo grande demais para ser um chamado")
            envelope = Envelope.de_dict(json.loads(arquivo.read_text(encoding="utf-8")))
            analista = Analista(self.chaves.carregar_privada(pedir_senha_chave()))
            texto = analista.decifrar(envelope)
        except (EnvelopeInvalido, json.JSONDecodeError):
            self.auditoria.registrar("chamado_rejeitado", usuario.nome, arquivo.name)
            raise
        self.auditoria.registrar("chamado_lido", usuario.nome, envelope.cabecalho["id"])
        return envelope, texto

    def cadastrar_analista(self, nome: str, senha: str, senha_chave: bytes) -> None:
        """Criar um analista exige a senha da chave privada do suporte (quem a possui administra)."""
        try:
            self.chaves.carregar_privada(senha_chave)
        except ValueError:
            self.auditoria.registrar("acesso_negado", nome.lower(), "senha da chave privada incorreta")
            raise AcessoNegado("senha da chave privada incorreta") from None
        self.autenticacao.cadastrar(nome, senha, perfil="analista")
