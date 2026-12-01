function compute(expression, body) {
  // ruleid: js-eval-dynamic
  eval(expression);
  // ruleid: js-eval-dynamic
  const f = new Function("a", body);
  // ok: js-eval-dynamic
  eval("1 + 1");
  // ok: js-eval-dynamic
  JSON.parse(expression);
  return f;
}
