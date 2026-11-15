const cp = require("child_process");

export function render(html, target) {
  document.querySelector("#out").innerHTML = html;
  cp.exec("convert " + target);
}
