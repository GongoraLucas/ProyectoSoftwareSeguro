"""Señales manuales de seguridad (fase Modify).

Cada señal es una función ``signal_x(text, language) -> SignalResult(value, lines)``:

* ``value``: número (conteo de líneas coincidentes, 0/1 o métrica) → **columna de features**.
* ``lines``: líneas (1-indexadas, relativas al fragmento) donde aparece → **evidencia** del hallazgo.

Regla no negociable (AGENTS.md §2.2): ninguna señal asigna una categoría OWASP. Solo producen
números para el modelo y localizan líneas. Un registro central (``SIGNALS``) permite generar la
matriz de columnas (``compute_signal_row``) y recuperar la evidencia (``evidence_lines``).

Las señales trabajan sobre el texto **sin comentarios pero con los literales intactos** (a
diferencia de ``normalize``, que los abstrae), porque aquí importan valores como ``"MD5"``,
``origins: "*"`` o ``verify=False``. Los comentarios se blanquean conservando los saltos de línea
para que los números de línea no se desplacen.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

import pandas as pd

__all__ = [
    "SIGNALS",
    "Signal",
    "SignalResult",
    "compute_signal_row",
    "compute_signals",
    "evidence_lines",
    "signal_columns",
    "signal_matrix",
    "strip_comments_keep_lines",
]

CODE = frozenset({"python", "java", "typescript", "javascript"})
JS = frozenset({"typescript", "javascript"})
CONFIG = frozenset({"yaml", "json", "dockerfile", "gradle", "xml", "text", "properties"})
ALL: frozenset[str] | None = None  # sin restricción de lenguaje


@dataclass(frozen=True)
class SignalResult:
    """Valor numérico de una señal y las líneas (1-indexadas) donde se observó."""

    value: float
    lines: tuple[int, ...] = ()


@dataclass(frozen=True)
class Signal:
    """Entrada del registro: nombre de columna, familia (ARQUITECTURA §3) y función."""

    name: str
    family: str
    fn: Callable[[str, str], SignalResult]


# --------------------------------------------------------------------------- utilidades

_BLOCK = re.compile(r"/\*.*?\*/", re.S)
_LINE_SLASH = re.compile(r"(?<![:\"'\\])//[^\n]*")
_HTML_BLOCK = re.compile(r"<!--.*?-->", re.S)
_HASH = re.compile(r"(?m)(^|\s)#(?!\{)[^\n]*")
_HASH_LANGS = frozenset({"python", "yaml", "dockerfile", "text", "properties"})


def _blank(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def strip_comments_keep_lines(text: str, language: str) -> str:
    """Blanquea comentarios sin cambiar el número de líneas (la evidencia exige línea exacta)."""
    text = text if isinstance(text, str) else ""
    if language in CODE - {"python"} or language in {"gradle"}:
        text = _BLOCK.sub(_blank, text)
        text = _LINE_SLASH.sub(_blank, text)
    if language == "python":
        text = _HASH.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)
    elif language in _HASH_LANGS:
        text = _HASH.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)
    if language == "xml":
        text = _HTML_BLOCK.sub(_blank, text)
    return text


def _regexes(*patterns: str, flags: int = re.I) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, flags) for p in patterns)


def _line_signal(
    patterns: tuple[re.Pattern[str], ...],
    languages: frozenset[str] | None = ALL,
    *,
    exclude: tuple[re.Pattern[str], ...] = (),
) -> Callable[[str, str], SignalResult]:
    """Señal = nº de líneas que casan algún patrón (y ninguno de ``exclude``)."""

    def fn(text: str, language: str) -> SignalResult:
        if languages is not None and language not in languages:
            return SignalResult(0.0)
        hits = []
        for number, line in enumerate(strip_comments_keep_lines(text, language).splitlines(), 1):
            if any(p.search(line) for p in patterns) and not any(p.search(line) for p in exclude):
                hits.append(number)
        return SignalResult(float(len(hits)), tuple(hits))

    return fn


def _lines_of(text: str, language: str) -> list[tuple[int, str]]:
    return list(enumerate(strip_comments_keep_lines(text, language).splitlines(), 1))


SIGNALS: dict[str, Signal] = {}


def _register(name: str, family: str, fn: Callable[[str, str], SignalResult]) -> None:
    SIGNALS[name] = Signal(name, family, fn)


# --------------------------------------------------------------------------- 1. Inyección

_SQL_WORDS = r"\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"

_register(
    "sql_concat",
    "inyeccion",
    _line_signal(
        _regexes(
            _SQL_WORDS + r".*(\"\s*\+|\+\s*\"|%\s*\(|\.format\(|\$\{|\bf\")",
            r"\bf[\"'].*" + _SQL_WORDS.strip(r"\b") + r".*\{",
            r"[\"'`].*" + _SQL_WORDS + r".*[\"'`]\s*\+",
        ),
        CODE,
    ),
)
_register(
    "sql_sink_call",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\.(executeQuery|executeUpdate|createStatement|prepareCall)\s*\(",
            r"\bcreateNativeQuery\s*\(|\bjdbcTemplate\.(query|update)\w*\s*\(",
            r"\.(execute|executemany|raw)\s*\(.*(\+|%|\.format|\bf[\"'])",
            r"\$(queryRaw|executeRaw)Unsafe|\.query\s*\(\s*`[^`]*\$\{",
        ),
        CODE,
    ),
)
_register(
    "sql_parameterized",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\bprepareStatement\s*\(",
            r"\.setString\s*\(|\.setInt\s*\(|\.setLong\s*\(",
            r"\.(execute|query)\s*\([^)]*,\s*[\(\[]",
            r"\$\d+|:\w+\b.*\bparams?\b|\bbindparam\b|\bNamedParameter",
        ),
        CODE,
    ),
)
_register(
    "nosql_operator_injection",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\$where\b|\$ne\b|\$gt\b|\$regex\b",
            r"\.(find|findOne|deleteMany|updateOne)\s*\(\s*(req|request)\.(body|query|params)",
        ),
        JS,
    ),
)
_register(
    "command_exec",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(",
            r"\bos\.(system|popen)\s*\(|\bsubprocess\.\w+\s*\(.*shell\s*=\s*True",
            r"\b(child_process\.)?(exec|execSync)\s*\(|\bspawn\s*\(.*shell\s*:\s*true",
            r"\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(\s*[a-z_]+\s*\)",
        ),
        CODE,
    ),
)
_register(
    "ldap_xpath_query",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\b(DirContext|InitialDirContext|ldap\w*)\b.*\bsearch\s*\(|\bldap\.search",
            r"\.(evaluate|compile)\s*\(.*(\+|%|\bf[\"'])|\bxpath\s*\(.*(\+|%|\bf[\"'])",
        ),
        CODE,
    ),
)
_register(
    "html_output_unescaped",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\.(innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML",
            r"\bres\.send\s*\(.*(req|request)\.|\bMarkup\s*\(|\|\s*safe\b|\bmark_safe\s*\(",
            r"\.getWriter\(\)\.(print|println|write)\s*\(.*(getParameter|\+)",
            r"\bHTMLResponse\s*\(.*(\+|\bf[\"'])",
        ),
        CODE,
    ),
)
_register(
    "path_from_input",
    "inyeccion",
    _line_signal(
        _regexes(
            r"\bnew\s+File(InputStream|OutputStream|Reader)?\s*\(.*(\+|getParameter|getHeader)",
            r"\b(open|send_file|send_from_directory)\s*\(.*(request\.|\+|\bf[\"'])",
            r"\b(readFile|readFileSync|createReadStream|sendFile)\s*\(.*(req\.|\+|`)",
            r"\bPaths?\.get\s*\(.*(\+|getParameter)",
        ),
        CODE,
    ),
)

# --------------------------------------------------------------------------- 2. authn/authz

_ROUTE = _regexes(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b",
    r"@(Get|Post|Put|Patch|Delete|All)\s*\(",
    r"@(app|router|bp|api|blueprint)\.(get|post|put|patch|delete|route)\s*\(",
    r"\b(app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*['\"`]/",
)
_AUTH = _regexes(
    r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b",
    r"@UseGuards\b|@Roles\b|@Public\b|@Authorized\b",
    r"\bDepends\s*\(\s*\w*(auth|user|token|current|security|jwt)\w*",
    r"\b(login_required|jwt_required|permission_required|requires_auth)\b",
    r"\b(authenticate|isAuthenticated|verifyToken|authMiddleware|passport\.authenticate)\b",
    r"\bhasRole\s*\(|\bhasAuthority\s*\(|\bhasPermission\s*\(",
)

_register("route_handler", "authz", _line_signal(_ROUTE, CODE))
_register("auth_annotation", "authz", _line_signal(_AUTH, CODE))


def signal_route_without_auth(text: str, language: str) -> SignalResult:
    """1 si el fragmento declara una ruta REST y no muestra ningún mecanismo de authn/authz.

    Solo informa de una *ausencia dentro del fragmento*: el contexto de clase llega en el texto
    del fragmento (``Fragment.context``) y los guards globales no son visibles; por eso es una
    característica probabilística para el modelo, nunca un veredicto.
    """
    if language not in CODE:
        return SignalResult(0.0)
    routes = _line_signal(_ROUTE, CODE)(text, language)
    if not routes.lines:
        return SignalResult(0.0)
    if _line_signal(_AUTH, CODE)(text, language).lines:
        return SignalResult(0.0)
    return SignalResult(1.0, routes.lines)


_register("route_without_auth", "authz", signal_route_without_auth)
_register(
    "ownership_check",
    "authz",
    _line_signal(
        _regexes(
            r"\b(getPrincipal|getAuthentication|currentUser|current_user|request\.user|req\.user)\b",
            r"\.(getOwner|owner_id|ownerId|userId|user_id)\b.*(==|equals|!==?)",
            r"\b(@AuthenticationPrincipal|@CurrentUser|@Req\s*\(\))",
        ),
        CODE,
    ),
)
_register(
    "csrf_or_cors_disabled",
    "authz",
    _line_signal(
        _regexes(
            r"\bcsrf\s*\(\s*\)\s*\.\s*disable|\bcsrf\.disable|\.csrf\(.*disable|csrf_exempt|csrf\s*:\s*false",
            r"\.permitAll\s*\(\s*\)|\banyRequest\(\)\s*\.\s*permitAll|\bauthorizeRequests\b.*permitAll",
        ),
        CODE,
    ),
)
_register(
    "admin_or_privileged_route",
    "authz",
    _line_signal(
        _regexes(
            r"['\"`]/(api/)?(v\d+/)?(admin|internal|debug|management|actuator)\b",
            r"\b(is_admin|isAdmin|role)\s*(==|=|:)\s*['\"]?(admin|true)",
        ),
        CODE,
    ),
)

# --------------------------------------------------------------------------- 3. validación

_register(
    "input_validation",
    "validacion",
    _line_signal(
        _regexes(
            r"@(Valid|Validated|NotNull|NotBlank|Size|Pattern|Min|Max|Email)\b",
            r"\bBaseModel\b|\bField\s*\(|\bvalidator\b|\bconstr\s*\(|\bconint\s*\(",
            r"@(IsString|IsInt|IsEmail|IsNotEmpty|IsOptional|Length|Matches|ValidateNested)\b",
            r"\bValidationPipe\b|\bclass-validator\b|\bz\.(object|string)\b|\bJoi\.|\bcheckSchema\b",
        ),
        CODE,
    ),
)
_register(
    "raw_request_input",
    "validacion",
    _line_signal(
        _regexes(
            r"\b(req|request)\.(body|query|params|args|form|json|headers|cookies)\b",
            r"\bgetParameter\s*\(|\bgetHeader\s*\(|\bgetCookies\s*\(|@RequestBody\s+Map\b",
            r"@(Body|Query|Param)\s*\(\s*\)\s*\w+\s*:\s*any\b",
        ),
        CODE,
    ),
)
_register(
    "mass_assignment",
    "validacion",
    _line_signal(
        _regexes(
            r"\bObject\.assign\s*\(.*(req|body)|\.\.\.\s*(req\.)?body\b|\bsave\s*\(\s*(req\.)?body\b",
            r"\bsetattr\s*\(.*request|\*\*\s*(request\.(json|data|form)|payload|body)\b",
            r"@RequestBody\s+(Map|\w*Entity|User|Account)\b|\bBeanUtils\.copyProperties\b",
        ),
        CODE,
    ),
)

# --------------------------------------------------------------------------- 4. criptografía

_register(
    "weak_hash",
    "criptografia",
    _line_signal(
        _regexes(
            r"[\"'](md5|md2|sha-?1)[\"']",
            r"\bhashlib\.(md5|sha1)\b|\bMessageDigest\.getInstance\s*\(\s*[\"'](md5|sha-?1)",
            r"\bcreateHash\s*\(\s*[\"'](md5|sha1)[\"']|\bDigestUtils\.(md5|sha1)\w*\b",
        ),
        CODE,
    ),
)
_register(
    "weak_cipher",
    "criptografia",
    _line_signal(
        _regexes(
            r"[\"'](DES|DESede|RC4|RC2|Blowfish)(/[A-Z]+/\w+)?[\"']",
            r"[\"']AES/ECB|\bMODE_ECB\b|\baes-\d+-ecb\b|\bCipher\.getInstance\s*\(\s*[\"']AES[\"']",
            r"\bcreateCipher\s*\(|\bnew\s+DESKeySpec\b|\bARC4\b",
        ),
        CODE,
    ),
)
_register(
    "insecure_random",
    "criptografia",
    _line_signal(
        _regexes(
            r"\bnew\s+Random\s*\(|\bMath\.random\s*\(|\bjava\.util\.Random\b|\bThreadLocalRandom\b",
            r"\brandom\.(random|randint|choice|randrange|seed)\s*\(",
        ),
        CODE,
        exclude=_regexes(r"\bSecureRandom\b", r"\bsecrets\."),
    ),
)
_register(
    "secure_crypto_api",
    "criptografia",
    _line_signal(
        _regexes(
            r"\bSecureRandom\b|\bsecrets\.(token|choice|randbelow)|\bcrypto\.randomBytes\b",
            r"\bAES/GCM|\bbcrypt\b|\bargon2\b|\bscrypt\b|\bPBKDF2\b|\bSHA-?(256|384|512)\b|sha(256|512)\b",
            r"\bBCryptPasswordEncoder\b|\bArgon2PasswordEncoder\b|\bPasswordEncoder\b",
        ),
        CODE,
    ),
)
_register(
    "tls_verification_disabled",
    "criptografia",
    _line_signal(
        _regexes(
            r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b",
            r"\brejectUnauthorized\s*:\s*false|\bNODE_TLS_REJECT_UNAUTHORIZED\b.*0",
            r"\bTrustAllCerts|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bNoopHostnameVerifier\b",
            r"\bcheckServerTrusted\s*\([^)]*\)\s*\{\s*\}|\bsetHostnameVerifier\s*\(.*->\s*true",
            r"\bsslmode\s*=\s*disable|\bssl\s*:\s*false|\bhttp://(?!localhost|127\.|0\.0\.0\.0)",
        ),
        ALL,
    ),
)

# --------------------------------------------------------------------------- 5. excepciones

_register(
    "empty_catch",
    "excepciones",
    _line_signal(
        _regexes(
            r"\bcatch\s*(\([^)]*\))?\s*\{\s*\}",
            r"\bexcept(\s+\w+(\s+as\s+\w+)?)?\s*:\s*(pass|\.\.\.)\s*$",
            r"\.catch\s*\(\s*\(?\s*\w*\s*\)?\s*=>\s*\{\s*\}\s*\)",
        ),
        CODE,
    ),
)


def signal_bare_except_pass(text: str, language: str) -> SignalResult:
    """``except:`` (o ``except Exception:``) cuya primera sentencia es ``pass``/``continue``."""
    if language != "python":
        return SignalResult(0.0)
    rows = _lines_of(text, language)
    hits = []
    for idx, (number, line) in enumerate(rows):
        if re.match(r"\s*except(\s+(Exception|BaseException))?\s*:\s*$", line):
            nxt = next((r for _, r in rows[idx + 1 :] if r.strip()), "")
            if re.match(r"\s*(pass|continue|\.\.\.)\s*$", nxt):
                hits.append(number)
    return SignalResult(float(len(hits)), tuple(hits))


def signal_catch_empty_block(text: str, language: str) -> SignalResult:
    """``catch (...) {`` cuyo cuerpo está vacío en la línea siguiente (Java/TS/JS)."""
    if language not in {"java"} | JS:
        return SignalResult(0.0)
    rows = _lines_of(text, language)
    hits = []
    for idx, (number, line) in enumerate(rows):
        if re.search(r"\bcatch\s*(\([^)]*\))?\s*\{\s*$", line):
            nxt = next((r for _, r in rows[idx + 1 :] if r.strip()), "")
            if nxt.strip().startswith("}"):
                hits.append(number)
    return SignalResult(float(len(hits)), tuple(hits))


_register("bare_except_pass", "excepciones", signal_bare_except_pass)
_register("catch_empty_block", "excepciones", signal_catch_empty_block)
_register(
    "stacktrace_exposed",
    "excepciones",
    _line_signal(
        _regexes(
            r"\.printStackTrace\s*\(|\btraceback\.(format_exc|print_exc)\s*\(",
            r"\b(res|response)\.(send|json|status\(\d+\)\.(send|json))\s*\(.*(err|error|e)\.(stack|message)",
            r"\breturn\b.*\b(str\s*\(\s*e\s*\)|e\.getMessage\s*\(\)|e\.toString\s*\(\))",
            r"\bdetail\s*=\s*str\s*\(\s*(e|exc|err)\s*\)",
        ),
        CODE,
    ),
)
_register(
    "logging_sensitive",
    "excepciones",
    _line_signal(
        _regexes(
            r"\b(log|logger|logging|console)\.\w+\s*\(.*(password|passwd|secret|token|authorization|card)",
            r"\bSystem\.(out|err)\.print\w*\s*\(.*(password|secret|token)",
            r"\bprint\s*\(.*(password|secret|token)",
        ),
        CODE,
    ),
)
_register(
    "logging_present",
    "excepciones",
    _line_signal(
        _regexes(r"\b(log|logger|logging)\.(info|warn|warning|error|debug)\s*\(", r"\b@Slf4j\b"),
        CODE,
    ),
)

# --------------------------------------------------------------------------- 6. configuración

_register(
    "debug_enabled",
    "configuracion",
    _line_signal(
        _regexes(
            r"\bdebug\s*[:=]\s*(true|1|\"true\")\b|\bDEBUG\s*=\s*True\b|\bapp\.run\(.*debug\s*=\s*True",
            r"\bshow[-_]?(sql|stacktrace)\s*[:=]\s*true|\bshow-details\s*[:=]\s*always\b",
            r"\blogging\.level\.\S+\s*[:=]\s*(debug|trace)|\bFLASK_DEBUG\b|\bNODE_ENV\s*[:=]\s*development",
        ),
        ALL,
    ),
)
_register(
    "cors_wildcard",
    "configuracion",
    _line_signal(
        _regexes(
            r"\ballow(ed)?[-_ ]?origins?\w*\s*[\[:=(]\s*[\[\(]?\s*[\"']?\*",
            r"\bAccess-Control-Allow-Origin[\"']?\s*[:,=]\s*[\"']?\*",
            r"@CrossOrigin\s*(\(\s*(origins\s*=\s*)?[\"']\*[\"']\s*\))?\s*$|\borigin\s*:\s*(true|[\"']\*[\"'])",
            r"\ballow_credentials\s*=\s*True|\ballowCredentials\s*(\(true\)|:\s*true)",
        ),
        ALL,
    ),
)
_register(
    "actuator_exposed",
    "configuracion",
    _line_signal(
        _regexes(
            r"\bmanagement\.endpoints?\.web\.exposure\.include\s*[:=]\s*[\"']?\*",
            r"^\s*include\s*:\s*[\"']?\*[\"']?\s*$",
            r"/actuator\b.*permitAll|\bmanagement\.endpoint\.\w+\.enabled\s*[:=]\s*true|\bswagger-ui\b",
        ),
        ALL,
    ),
)
_register(
    "container_privileged",
    "configuracion",
    _line_signal(
        _regexes(
            r"^\s*USER\s+root\b|\bprivileged\s*:\s*true|\bnetwork_mode\s*:\s*[\"']?host|\bcap_add\b",
            r"\brunAsUser\s*:\s*0\b|\ballowPrivilegeEscalation\s*:\s*true|/var/run/docker\.sock",
        ),
        ALL,
    ),
)
_register(
    "db_port_exposed",
    "configuracion",
    _line_signal(
        _regexes(
            r"[\"'-]\s*[\"']?\d{4,5}\s*:\s*(3306|5432|27017|6379|1433|1521|9200|5672)\b",
            r"[\"']?0\.0\.0\.0:\d+:\d+",
        ),
        ALL,
    ),
)
_register(
    "unpinned_version",
    "configuracion",
    _line_signal(
        _regexes(
            r"^\s*FROM\s+[^\s:@]+(\s+AS\s+\w+)?\s*$|:latest\b",
            r"[\"']\s*[\^~*]\s*\d|\"\s*(latest|\*)\s*\"|[\"']>=\s*\d|^\s*[A-Za-z0-9_.\-]+\s*(>=|~=)\s*\d",
            r"^\s*[A-Za-z][A-Za-z0-9_.\-]*\s*$|\bversion\s*[:=]\s*[\"']?(latest|LATEST|RELEASE)\b",
        ),
        CONFIG,
    ),
)
_register(
    "http_plain_endpoint",
    "configuracion",
    _line_signal(
        _regexes(
            r"\bserver\.ssl\.enabled\s*[:=]\s*false|\bsecure\s*[:=]\s*false|\brequire_ssl\s*=\s*False",
            r"\bhttponly\s*[:=]\s*false|\bsession_cookie_secure\s*=\s*False|\bsameSite\s*[:=]\s*[\"']?none",
            r"\bsecurity\.require-ssl\s*[:=]\s*false|\bhttp://[\w.\-]+/",
        ),
        ALL,
    ),
)
_register(
    "security_headers_present",
    "configuracion",
    _line_signal(
        _regexes(
            r"\bhelmet\s*\(|\bX-Content-Type-Options\b|\bContent-Security-Policy\b|\bStrict-Transport-Security\b",
            r"\bheaders\(\)\.(frameOptions|contentSecurityPolicy|httpStrictTransportSecurity)\b",
            r"\bSecurityMiddleware\b|\bflask_talisman\b|\bTalisman\s*\(",
        ),
        ALL,
    ),
)

# --------------------------------------------------------------------------- 7. secretos / JWT

_SECRET_KEY = r"(password|passwd|pwd|secret|api[_-]?key|apikey|token|private[_-]?key|access[_-]?key|credential)"
_register(
    "hardcoded_secret",
    "secretos",
    _line_signal(
        _regexes(
            r"\b\w*" + _SECRET_KEY + r"\w*\s*[:=]\s*[\"'][^\"'\s${}]{4,}[\"']",
            r"\b\w*" + _SECRET_KEY + r"\w*\s*[:=]\s*[^\s\"'${}#]{4,}\s*$",
            r"\b(AKIA[0-9A-Z]{12,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|eyJ[A-Za-z0-9_\-]{10,}\.)",
            r"\bjdbc:\w+://[^\s\"']*[?&]password=\w+|://\w+:\w+@",
        ),
        ALL,
        exclude=_regexes(
            r"\b(os\.environ|getenv|process\.env|System\.getenv|\$\{[^}]*\})",
            r"=\s*[\"'](true|false|none|null|changeme_env)[\"']",
            r"\b(def|class|import|from)\b|\bpassword\s*:\s*(str|string|Optional)",
        ),
    ),
)
_register(
    "secret_from_env",
    "secretos",
    _line_signal(
        _regexes(
            r"\bos\.(environ|getenv)\b|\bprocess\.env\b|\bSystem\.getenv\b|@Value\s*\(\s*[\"']\$\{",
            r"\$\{\w+[:}]|\bSecretStr\b|\bConfigService\b|\bsecrets_manager\b",
        ),
        ALL,
    ),
)
_register(
    "default_credentials",
    "secretos",
    _line_signal(
        _regexes(
            r"[\"'](admin|root|test|guest|user|password|123456|changeme|default|secret)[\"']"
            r"\s*[,)]?\s*(,|\))\s*[\"'](admin|root|test|guest|password|123456|changeme|default|secret)[\"']",
            r"\b(username|user)\s*[:=]\s*[\"']?(admin|root|sa|postgres)[\"']?\s*$",
            r"\bpassword\s*[:=]\s*[\"']?(admin|root|password|123456|changeme|postgres|secret|test)[\"']?\s*$",
        ),
        ALL,
    ),
)
_register(
    "jwt_unverified",
    "secretos",
    _line_signal(
        _regexes(
            r"\bverify_signature[\"']?\s*[:=]\s*False|\bverify\s*=\s*False.*\bjwt\b|\balgorithms?\s*[:=]\s*\[?\s*[\"']none[\"']",
            r"\bjwt\.decode\s*\((?![^\n]*(verify|algorithms|key|secret))|\bjwt_decode\b|\.parseClaimsJwt\s*\(",
            r"\bignoreExpiration\s*:\s*true|\bjwt\.(sign|encode)\s*\([^)]*[\"']none[\"']|\balg[\"']?\s*[:=]\s*[\"']none",
        ),
        ALL,
    ),
)
_register(
    "jwt_usage",
    "secretos",
    _line_signal(
        _regexes(r"\bjwt\b|\bJwtParser\b|\bJwts\.\w+|\bJsonWebToken\b|\bJwtService\b|\bBearer\b"),
        ALL,
    ),
)

# --------------------------------------------------------------------------- 8. rutas REST / API


def _route_literals(text: str, language: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for number, line in _lines_of(text, language):
        if any(p.search(line) for p in _ROUTE):
            m = re.search(r"[\"'`](/[^\"'`]*)[\"'`]", line)
            if m:
                out.append((number, m.group(1)))
    return out


def signal_path_id_param(text: str, language: str) -> SignalResult:
    """Rutas con identificador de objeto (``/{id}``, ``/:id``, ``<int:id>``): superficie BOLA."""
    if language not in CODE:
        return SignalResult(0.0)
    hits = [
        n
        for n, p in _route_literals(text, language)
        if re.search(r"\{\w*id\w*\}|:\w*id\b|<(\w+:)?\w*id>|\{\w+\}|/:\w+", p, re.I)
    ]
    hits += [
        n
        for n, line in _lines_of(text, language)
        if re.search(r"@PathVariable\b|@Param\s*\(\s*[\"']\w*id|\bPath\s*\(", line, re.I)
        and n not in hits
    ]
    return SignalResult(float(len(hits)), tuple(sorted(hits)))


def signal_api_versioned(text: str, language: str) -> SignalResult:
    """Rutas con prefijo de versión ``/v1`` o ``/api/v2``."""
    hits = [n for n, p in _route_literals(text, language) if re.search(r"/v\d+(/|$)", p)]
    return SignalResult(float(len(hits)), tuple(hits))


def signal_write_verb(text: str, language: str) -> SignalResult:
    """Handlers que mutan estado (POST/PUT/PATCH/DELETE)."""
    if language not in CODE:
        return SignalResult(0.0)
    pattern = re.compile(
        r"@(Post|Put|Patch|Delete)(Mapping)?\b|\.(post|put|patch|delete)\s*\(\s*['\"`]/"
        r"|methods\s*=\s*\[[\"'](POST|PUT|PATCH|DELETE)",
        re.I,
    )
    hits = [n for n, line in _lines_of(text, language) if pattern.search(line)]
    return SignalResult(float(len(hits)), tuple(hits))


def signal_listing_without_limit(text: str, language: str) -> SignalResult:
    """Endpoint/consulta que lista colecciones sin evidencia de paginación o límite."""
    if language not in CODE:
        return SignalResult(0.0)
    body = strip_comments_keep_lines(text, language)
    listing = _line_signal(
        _regexes(
            r"\b(findAll|find_all|findMany)\b|\.all\s*\(\s*\)|(?:\.find\s*\(\s*\{\s*\}\s*\)|SELECT\s+\*\s+FROM)",
            r"\.(query|execute)\s*\(.*SELECT\s+\*",
        ),
        CODE,
    )(text, language)
    if not listing.lines:
        return SignalResult(0.0)
    if re.search(
        r"\b(limit|offset|page|pageable|pagesize|page_size|take|skip|top|fetch\s+first|paginate)\b",
        body,
        re.I,
    ):
        return SignalResult(0.0)
    return SignalResult(1.0, listing.lines)


_register("path_id_param", "rutas_api", signal_path_id_param)
_register("api_versioned", "rutas_api", signal_api_versioned)
_register("write_verb", "rutas_api", signal_write_verb)
_register("listing_without_limit", "rutas_api", signal_listing_without_limit)
_register(
    "pagination_or_limit",
    "rutas_api",
    _line_signal(
        _regexes(
            r"\b(Pageable|PageRequest|page_size|pageSize|limit|offset|take|skip|paginate)\b",
            r"@Max\s*\(|\bmaxItems\b|\bmaximum\s*:",
        ),
        ALL,
    ),
)
_register(
    "rate_limit_present",
    "rutas_api",
    _line_signal(
        _regexes(
            r"\brate[-_ ]?limit\w*|\bThrottler\w*|@Throttle\b|\bslowapi\b|\bBucket4j\b|\bRateLimiter\b",
            r"\bx-ratelimit\b|\bexpress-rate-limit\b|\bmaxRequests\b|\bresilience4j\b",
        ),
        ALL,
    ),
)
_register(
    "sensitive_data_in_response",
    "rutas_api",
    _line_signal(
        _regexes(
            r"\b(return|res\.(send|json))\b.*\b(user|account|customer)\b\s*[;)]?\s*$",
            r"\bresponse_model\s*=\s*None|\bSELECT\s+\*\s+FROM\s+(users?|accounts?|customers?)\b",
            r"\b(password|passwordHash|password_hash|ssn|secret)\b.*\b(return|json|send|response)\b",
        ),
        CODE,
    ),
)

# --------------------------------------------------------------------------- 9. consumo de URLs / SSRF / deserialización / dependencias

_register(
    "outbound_http_call",
    "urls_externas",
    _line_signal(
        _regexes(
            r"\brequests\.(get|post|put|delete|head|request)\s*\(|\bhttpx\.\w+\s*\(|\burlopen\s*\(",
            r"\b(new\s+URL|RestTemplate|WebClient|HttpClient|openConnection)\b|\.getForObject\s*\(",
            r"\b(axios|fetch|got|http\.get|https\.get|HttpService)\b\s*[.(]",
        ),
        CODE,
    ),
)
_register(
    "url_from_user_input",
    "urls_externas",
    _line_signal(
        _regexes(
            r"\b(requests|httpx)\.\w+\s*\(\s*(request\.|url\b|f[\"']|\w+\s*\+)",
            r"\bnew\s+URL\s*\(\s*(request\.|\w*(param|url|uri)\w*|.*getParameter)",
            r"\b(axios|fetch|got)(\.\w+)?\s*\(\s*(req\.|`[^`]*\$\{|\w*url\w*\b)",
            r"\b(getForObject|getForEntity|exchange)\s*\(\s*(\w*url\w*|\w+\s*\+)",
        ),
        CODE,
    ),
)
_register(
    "unsafe_deserialization",
    "urls_externas",
    _line_signal(
        _regexes(
            r"\bpickle\.loads?\s*\(|\bmarshal\.loads?\b|\byaml\.load\s*\((?![^)]*SafeLoader)",
            r"\bnew\s+ObjectInputStream\b|\.readObject\s*\(\s*\)|\bXMLDecoder\b|\benableDefaultTyping\b",
            r"\bnode-serialize\b|\bunserialize\s*\(|\bserialize\.unserialize\b",
        ),
        CODE,
    ),
)
_register(
    "xxe_parser",
    "urls_externas",
    _line_signal(
        _regexes(
            r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\b",
            r"\bxml\.etree|\blxml\.etree|\bxml\.sax|\bresolve_entities\s*=\s*True",
        ),
        CODE,
    ),
)
_register(
    "dependency_pinned",
    "urls_externas",
    _line_signal(
        _regexes(r"^\s*[A-Za-z0-9_.\-]+\s*==\s*\d|\"[\w@/.\-]+\"\s*:\s*\"\d+\.\d+\.\d+\""),
        CONFIG,
    ),
)

# --------------------------------------------------------------------------- 10. métricas de código

_CALL = re.compile(r"\b[A-Za-z_]\w*\s*\(")
_BRANCH = re.compile(
    r"\b(if|elif|else\s+if|for|while|case|catch|except|and|or|&&|\|\|)\b|&&|\|\||\?\s*[^:?]+:",
)
_NOT_CALLS = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "def", "function", "elif"}
)


def _metric(fn: Callable[[str, str], float]) -> Callable[[str, str], SignalResult]:
    return lambda text, language: SignalResult(float(fn(text, language)))


def _loc(text: str, language: str) -> int:
    return sum(1 for _, line in _lines_of(text, language) if line.strip())


def _calls(text: str, language: str) -> int:
    body = strip_comments_keep_lines(text, language)
    return sum(
        1 for m in _CALL.finditer(body) if m.group(0).split("(")[0].strip() not in _NOT_CALLS
    )


def _complexity(text: str, language: str) -> int:
    body = strip_comments_keep_lines(text, language)
    return 1 + sum(1 for _ in _BRANCH.finditer(body))


def _nesting(text: str, language: str) -> int:
    rows = [line for _, line in _lines_of(text, language) if line.strip()]
    if not rows:
        return 0
    if language == "python" or language in CONFIG:
        indents = [len(r) - len(r.lstrip(" ")) for r in rows]
        return (max(indents) - min(indents)) // 4
    depth = peak = 0
    for ch in "".join(rows):
        if ch == "{":
            depth += 1
            peak = max(peak, depth)
        elif ch == "}":
            depth = max(0, depth - 1)
    return peak


_register("metric_loc", "metricas", _metric(_loc))
_register("metric_calls", "metricas", _metric(_calls))
_register("metric_complexity", "metricas", _metric(_complexity))
_register("metric_nesting", "metricas", _metric(_nesting))

# --------------------------------------------------------------------------- API pública


def signal_columns() -> list[str]:
    """Nombres de columna, en el orden estable del registro."""
    return list(SIGNALS)


def compute_signals(text: str, language: str) -> dict[str, SignalResult]:
    """Evalúa todas las señales sobre un fragmento (``language`` en minúsculas)."""
    text = text if isinstance(text, str) else ""
    language = (language or "text").lower()
    return {name: sig.fn(text, language) for name, sig in SIGNALS.items()}


def compute_signal_row(text: str, language: str) -> dict[str, float]:
    """Solo los valores numéricos (una fila de la matriz de características)."""
    return {name: res.value for name, res in compute_signals(text, language).items()}


def evidence_lines(
    text: str, language: str, names: Iterable[str] | None = None
) -> dict[str, tuple[int, ...]]:
    """Líneas de evidencia (1-indexadas en el fragmento) de las señales que se activaron."""
    results = compute_signals(text, language)
    wanted = set(names) if names is not None else set(results)
    return {n: r.lines for n, r in results.items() if n in wanted and r.lines}


def signal_matrix(texts: Iterable[str], languages: Iterable[str]) -> pd.DataFrame:
    """Matriz (filas = fragmentos, columnas = señales) lista para el ``ColumnTransformer``."""
    rows = [compute_signal_row(t, lang) for t, lang in zip(texts, languages, strict=True)]
    return pd.DataFrame(rows, columns=signal_columns(), dtype=float)
