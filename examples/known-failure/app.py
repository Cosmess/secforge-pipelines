"""Controle positivo: fonte analisada como texto; não executar."""


def unsafe(value: str) -> None:
    exec(value)  # noqa: S102 — ocorrência deliberada para teste estático
