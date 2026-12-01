import ast


def compute(expression, code):
    # ruleid: python-eval-exec-dynamic
    eval(expression)
    # ruleid: python-eval-exec-dynamic
    exec(code)
    # ok: python-eval-exec-dynamic
    eval("1 + 1")
    # ok: python-eval-exec-dynamic
    ast.literal_eval(expression)
