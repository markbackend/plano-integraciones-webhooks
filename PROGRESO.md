# Progreso del plano plano-integraciones-webhooks

Anotar cada paso terminado (por si se corta la sesión).

- [x] 1a. Leída la guía (INDICE, 04 seguridad, 05 integraciones, 11 cola en base, 16 automatizaciones) y el
      plano plano-leads-formulario-ia-crm (firmas, cola CRM, tablero con CSRF, Sheets con RAW).
- [x] 1b. Investigar documentación oficial y escribir APRENDIZAJE.md (firmas Slack y Standard Webhooks
      comprobadas con los ejemplos oficiales)
- [x] 2. Construir: conector/ (tiempo, config, firmas, reglas, almacen, conectores, simuladores, procesador, app),
      reglas.yaml de ejemplo, .env.example, requirements.txt, .gitignore, pytest.ini. Venv creado.
- [x] 3. Probar: 176 pruebas pasan (tests/test_firmas, test_reglas, test_cola, test_conectores, test_app).
      Bug encontrado: 415 salía como 400 (se decidía por el texto del error). demo.py da DEMO OK en < 1 s.
- [x] 4. Perfeccionar (instalación limpia, servidor real, revisar_entrega.py, relectura)
      - [x] 4a. Instalación limpia en salidas/instalacion-limpia: 178 pruebas pasan y DEMO OK.
      - [x] 4b. Servidor real (uvicorn, puerto 8811): salud, webhook firmado, duplicado, firma falsa (401),
            origen desconocido (404), worker entregó, API con clave mala (401), panel, reenviar. Apagado.
      - [x] 4c. revisar_entrega.py: solo marca que falta README (paso 5).
      - [x] 4d. Relectura: fecha_local tomaba fechas sin zona con la hora de la PC y no convertía Unix
            (Stripe 'created'). Arreglado en tiempo.desde_texto + 6 pruebas. 184 pasan.
- [x] 5. Documentar: README, PLANO.json, ESTADO.json, LICENSE, Dockerfile, .dockerignore, Procfile,
      enviar_webhook.py + ejemplos/formulario.json (probado contra uvicorn real). revisar_entrega.py: sin
      problemas. Instalación limpia resincronizada: 184 pasan, DEMO OK.
- [x] 6. Git: repo main, identidad local markbackend (noreply), commit "Plano base: ...", remote origin
      https://github.com/markbackend/plano-integraciones-webhooks.git. Sin push (falta crear el repo y subirlo).
