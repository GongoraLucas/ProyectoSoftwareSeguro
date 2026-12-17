"""Muestra inerte de concatenación SQL insegura para análisis estático.

No ejecuta consultas ni se conecta a una base de datos.
"""


def build_user_query(username: str) -> str:
    return "SELECT * FROM users WHERE username = '" + username + "'"

