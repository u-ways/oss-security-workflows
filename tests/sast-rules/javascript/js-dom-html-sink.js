function show(element, html, name) {
  // ruleid: js-dom-html-sink
  element.innerHTML = html;
  // ruleid: js-dom-html-sink
  document.write(name);
  // ruleid: js-dom-html-sink
  element.insertAdjacentHTML("beforeend", html);
  // ok: js-dom-html-sink
  element.innerHTML = "<p>loading</p>";
  // ok: js-dom-html-sink
  element.textContent = html;
}
