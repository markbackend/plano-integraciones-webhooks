"""Estilo base para las páginas HTML de los planos (paneles /admin, formularios públicos, demos).

Cómo se usa: en la función que arma la página, poner {ESTILO_BASE} AL FINAL del <style> (después de las reglas
propias), así gana en lo que importa: celular, formularios, tablas y botones. No usa fuentes ni archivos externos,
así que funciona con la CSP "default-src 'none'; style-src 'unsafe-inline'".
"""

ESTILO_BASE = """
:root{--fondo:#f3f4f6;--tarjeta:#fff;--texto:#1f2328;--suave:#5b6470;--borde:#e3e6ea;--marca:#1f5fbf;--marca-osc:#174a96;
--ok:#1a7f37;--ok-fondo:#e8f5ec;--alerta:#9a6700;--alerta-fondo:#fff6d6;--error:#c62828;--error-fondo:#fdecea}
*{box-sizing:border-box}
html{background:var(--fondo)}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:15px;line-height:1.5;color:var(--texto);
background:var(--tarjeta);max-width:1100px;margin:24px auto;padding:24px 28px;border-radius:12px;
box-shadow:0 1px 3px rgba(0,0,0,.06),0 8px 24px rgba(0,0,0,.05);overflow-wrap:anywhere}
h1{font-size:1.6rem;margin:0 0 16px;padding-bottom:12px;border-bottom:3px solid var(--marca)}
h2{font-size:1.2rem;margin:28px 0 10px}h3{font-size:1.05rem}
a{color:var(--marca);text-decoration:none}a:hover{text-decoration:underline}
small,.suave{color:var(--suave)}
table{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:14px}
th{background:#f7f8fa;color:var(--suave);font-weight:600;text-transform:uppercase;font-size:12px;letter-spacing:.03em}
th,td{border-bottom:1px solid var(--borde);padding:10px 10px;text-align:left;vertical-align:top}
tbody tr:hover,tr:hover td{background:#fafbfc}
form{margin:8px 0}
label{display:inline-flex;flex-direction:column;gap:4px;margin:0 12px 12px 0;font-weight:500;vertical-align:top;
min-width:min(220px,100%)}
label:has(input[type=checkbox]),label:has(input[type=radio]){flex-direction:row;align-items:center;font-weight:400}
label:has(textarea){display:flex}
input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=hidden]),select,textarea{font:inherit;
padding:8px 10px;border:1px solid #cfd4da;border-radius:8px;background:#fff;color:var(--texto);max-width:100%}
textarea{width:100%;min-height:90px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--marca);outline-offset:1px;border-color:var(--marca)}
button,input[type=submit],input[type=button]{font:inherit;font-weight:600;padding:8px 14px;border:0;border-radius:8px;
background:var(--marca);color:#fff;cursor:pointer}
button:hover,input[type=submit]:hover{background:var(--marca-osc)}
td button,td input[type=submit]{padding:5px 10px;font-size:13px;background:#eef2f7;color:var(--texto)}
td button:hover,td input[type=submit]:hover{background:#dde4ee}
pre,code{font-family:ui-monospace,Consolas,monospace;font-size:13px;background:#f6f8fa;border-radius:6px}
pre{padding:10px;overflow-x:auto;white-space:pre-wrap}code{padding:1px 4px}
.aviso{background:var(--alerta-fondo);border-left:4px solid var(--alerta);padding:10px 12px;border-radius:8px}
.etiqueta{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:#eef2f7}
.etiqueta.ok{background:var(--ok-fondo);color:var(--ok)}.etiqueta.alerta{background:var(--alerta-fondo);color:var(--alerta)}
.etiqueta.error{background:var(--error-fondo);color:var(--error)}
@media (max-width:700px){
 html{background:var(--tarjeta)}
 body{margin:0;padding:16px;border-radius:0;box-shadow:none}
 h1{font-size:1.35rem}
 table{display:block;overflow-x:auto;white-space:nowrap;-webkit-overflow-scrolling:touch}
 label{display:flex;margin-right:0}
 input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=hidden]),select{width:100%}
 button,input[type=submit]{min-height:40px}
}
"""
