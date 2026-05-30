from notebook_sentinel.rules.filesystem import check_filesystem
from notebook_sentinel.rules.network import check_network
from notebook_sentinel.rules.outputs import check_outputs
from notebook_sentinel.rules.python_ast import check_python_ast
from notebook_sentinel.rules.secrets import check_secrets
from notebook_sentinel.rules.shell import check_shell

RULES = [
    ("shell-commands", check_shell),
    ("secret-detection", check_secrets),
    ("network-access", check_network),
    ("filesystem-access", check_filesystem),
    ("python-ast", check_python_ast),
    ("output-scanning", check_outputs),
]
