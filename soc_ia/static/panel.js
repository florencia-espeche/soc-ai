// Recarga la página cuando cambia el estado, sin interrumpir a quien está escribiendo.
(() => {
  const nodo = document.querySelector("[data-firma]");
  if (nodo) {
    const caso = nodo.dataset.caso;
    const url = "/estado" + (caso ? "?caso=" + encodeURIComponent(caso) : "");
    const aviso = document.getElementById("novedades");
    let escribio = false;
    document.addEventListener("input", () => { escribio = true; });
    const revisar = async () => {
      if (document.hidden) return;
      try {
        const r = await fetch(url, { cache: "no-store" });
        if (r.status === 401) { location.reload(); return; }
        if (!r.ok) return;
        const { firma } = await r.json();
        if (firma === nodo.dataset.firma) return;
        if (!escribio && !nodo.hasAttribute("data-avisar")) location.reload();
        else if (aviso) aviso.hidden = false;
      } catch { /* El panel está cerrado: se reintenta en la próxima vuelta. */ }
    };
    setInterval(revisar, 3000);
    document.addEventListener("visibilitychange", revisar);
  }
  document.querySelectorAll("[data-recargar]").forEach((b) => b.addEventListener("click", () => location.reload()));
  document.querySelectorAll("[data-imprimir]").forEach((b) => b.addEventListener("click", () => window.print()));
  // Evita enviar dos veces el mismo formulario.
  document.addEventListener("submit", (e) => {
    const boton = e.submitter;
    if (boton) setTimeout(() => { boton.disabled = true; }, 0);
  });
  window.addEventListener("pageshow", () => document.querySelectorAll("button[disabled]").forEach((b) => { b.disabled = false; }));
})();
