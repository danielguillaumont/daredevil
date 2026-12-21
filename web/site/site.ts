// The landing page has no framework: fonts, tokens, styles and a copy button. Content is static
// HTML, with the catalog, monitor and status rendered at build time (vite.site.config.ts).
// Everything works without JavaScript; the copy buttons just stay hidden.
import "@fontsource-variable/inter/wght.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "../src/tokens.css";
import "./site.css";

for (const button of document.querySelectorAll<HTMLButtonElement>("[data-copy]")) {
  const code = button.parentElement?.querySelector("code");
  if (!code || !navigator.clipboard) continue;
  button.hidden = false;
  button.addEventListener("click", () => {
    // Copy the commands only, without the trailing comments.
    const text = (code.textContent ?? "")
      .split("\n")
      .map((line) => line.replace(/\s+#.*$/, ""))
      .join("\n");
    navigator.clipboard.writeText(text).then(
      () => {
        button.textContent = "Copied";
        setTimeout(() => (button.textContent = "Copy"), 1600);
      },
      () => {
        button.textContent = "Select and copy";
      },
    );
  });
}
