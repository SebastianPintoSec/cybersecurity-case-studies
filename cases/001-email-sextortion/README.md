# OSINT-001 | Anatomía de un correo de falsa sextorsión

**Estudio de caso defensivo · Chile · diciembre de 2026**  
Por Sebastián Pinto | Ingeniería en Informática y Ciberseguridad  
Versión 1.0 · 29 de diciembre de 2026 · Edición pública anonimizada.

> Un correo puede pasar SPF, DKIM y DMARC, y aun así ser fraudulento.

## Resumen ejecutivo

Este caso analiza un mensaje real de extorsión recibido en Chile que simulaba el compromiso de un equipo mediante inteligencia artificial. El remitente afirmaba disponer de grabaciones íntimas, presentaba datos personales como supuesta prueba y exigía un pago en Bitcoin en 48 horas. El mensaje no incluía pruebas de acceso, malware ni grabaciones.

La investigación combinó análisis de cabeceras SMTP, verificación criptográfica de DKIM, registros RDAP y BGP, DNS, consultas de blockchain y correlación de casos públicos. Los hallazgos apoyan la hipótesis de fraude masivo personalizado, pero no permiten determinar quién está detrás, si un servicio legítimo fue comprometido ni la fuente exacta de los datos personales.

## Hallazgos clave

| Hallazgo | Confianza | Qué significa |
|---|---|---|
| SPF, DKIM y DMARC: PASS según Microsoft | Alta | Autenticación del dominio, no legitimidad del contenido. |
| Verificación independiente DKIM: firma y hash del cuerpo válidos | Alta | El mensaje exportado coincide criptográficamente con la firma del dominio. |
| Relay SMTP en red registrada en Polonia | Alta | Punto de entrega externo observado por Microsoft. |
| Cliente SMTP indicado en red de hosting registrada en Turquía | Media | Pista que requiere confirmar en logs del servidor anterior. |
| Dirección Bitcoin válida, sin movimientos al consultar | Alta | No había fondos o transacciones observables en dicha dirección. |
| Reportes de textos prácticamente idénticos | Alta para similitud; baja para identidad común | Campañas con plantillas y sumas diferentes pueden provenir de operadores diferentes. |
| Acceso a cámara, dispositivo o credenciales | No demostrado | Afirmaciones de la amenaza, no evidencias. |

## 1. Alcance y privacidad

Estudio OSINT pasivo sobre una muestra legítimamente recibida. No se realizaron accesos a sistemas, escaneos de puertos, pruebas de explotación, interacción con el remitente ni transferencias. Los registros de red identifican proveedores, no individuos. 

Para reducir la exposición de la persona destinataria y de terceros potencialmente afectados, se excluyeron: EML original, correo y nombre de la víctima, identificadores de sesión, dirección de pago completa, hash del archivo original, timestamps exactos, dominio del remitente y host/IP completos. No se publica una copia de las amenazas.

## 2. Reconstrucción de la ruta

```mermaid
flowchart LR
    A["Cliente SMTP indicado<br/>Red hosting, AS212219"] -. "Salto anterior a Microsoft<br/>ESMTPSA / TLS" .-> B["Servidor Exim<br/>Relay de correo, AS41079"]
    B -->|"SMTP + TLS"| C["Microsoft EOP<br/>SPF/DKIM/DMARC: PASS"]
    C --> D["Correo no deseado<br/>SCL = 5"]
```

La secuencia reconstruida duró aproximadamente siete segundos según las cabeceras. El primer salto registrado en el proveedor externo presenta SMTP autenticado (ESMTPSA). Microsoft observó la IP del relay siguiente con mayor confianza; las cabeceras creadas fuera de Microsoft necesitan corroboración. Un origen de BGP no equivale a la ubicación física de un atacante.

## 3. Verificación de autenticación

| Mecanismo | Qué evalúa | Qué no demuestra |
|---|---|---|
| SPF | Si una IP puede enviar para el dominio de envelope | Identidad humana o veracidad. |
| DKIM | Firma del cuerpo y de encabezados seleccionados | Que el titular del dominio autorizó personalmente el mensaje. |
| DMARC | Alineación de identidad de dominio con SPF y/o DKIM | Que el contenido sea seguro. |

El proveedor receptor registró PASS en los tres controles. Adicionalmente, se verificó en local el archivo EML original. El procedimiento consistió en:

1. Canonicalizar los bytes del cuerpo mediante el modo relaxed indicado por DKIM.
2. Calcular SHA-256, codificar en Base64 y comparar con bh=.
3. Seleccionar los encabezados según h=, de abajo hacia arriba, respetando duplicados, y canonicalizarlos.
4. Incorporar DKIM-Signature con su valor b= vacío, sin CRLF final.
5. Obtener la clave pública del selector DNS (TXT) y verificar la firma RSA/SHA-256 con OpenSSL.

**Resultado real:** hash del cuerpo coincidente y OpenSSL `Verified OK`. La verificación es independiente del simple resultado almacenado por el proveedor receptor. Las cabeceras Received y el identificador SMTP autenticado no estaban incluidos en h=; por eso el primer salto no se considera prueba concluyente por sí mismo.

El DNS vigente se consultó el mismo día. La política DMARC observada era p=none; el correo pasó DMARC, por lo cual una política de rechazo por sí sola no habría evitado un mensaje que supera la alineación DMARC.

## 4. Inteligencia de red

| Rol | Red (ASN público) | Información de registro |
|---|---|---|
| Cliente SMTP indicado | AS212219 | Hosting, registro en Turquía. |
| Relay verificado por Microsoft | AS41079 | Hosting/correo, registro en Polonia. |

En RIPE RDAP se verificó la asignación de ambos bloques y en RIPEstat sus ASN observados. El relay tenía PTR consistente con su nombre SMTP; el cliente indicado no tenía resolución inversa individual. Los datos de RDAP y BGP son temporales. No se comprobó si el cliente era un VPS, VPN, proxy o equipo comprometido.

No se acusa a los titulares de las redes ni se recomienda bloquear ASN completos por una sola muestra.

## 5. Análisis de la demanda y blockchain

La demanda estaba expresada como un monto en dólares y una dirección Bitcoin dividida con espacios. Se validó el checksum Bech32 tras reconstruir el dato, y se consultó un explorador público. Al momento de análisis, no existían transacciones confirmadas ni pendientes. Una dirección sin movimientos no permite rastrear flujos ni sacar conclusiones sobre la identidad del operador.

También se identificó un reporte público con relato, asunto y plazo muy parecidos, pero con una dirección Bitcoin y suma diferentes. Esa segunda dirección tampoco registraba movimiento al consultarla. No existe evidencia suficiente para agruparlas bajo una misma entidad.

## 6. Correlación pública

| Fuente | Observación | Limitación |
|---|---|---|
| Reddit, AskChile, 22-dic-2026 | Publicación con pasajes casi idénticos; usuarios reportan mensajes semejantes. | Testimonios autodeclarados. |
| Chainabuse | Reporte de asunto idéntico y misma modalidad en español. | No se obtuvo el original de ese tercero. |
| CSIRT de Gobierno, 2022 | Alerta oficial de una variante análoga de sextorsión por email. | Precedente, no vinculación directa. |

La hipótesis más consistente es fraude por ingeniería social: se reutiliza una narrativa e incorpora información personal para generar credibilidad y presión. No es necesario atribuir el texto a un modelo de IA para explicar el fraude; la supuesta IA maliciosa es una afirmación del remitente.

## 7. Método reproducible en una muestra propia

### Paso 1: adquisición

Descarga desde tu proveedor el mensaje original en formato .eml, conserva una copia privada y calcula el SHA-256. No abras adjuntos o enlaces sospechosos. Nunca publiques evidencia sin anonimizar.

```bash
# macOS
shasum -a 256 evidencia.eml

# Linux
sha256sum evidencia.eml
```

### Paso 2: extracción sin exponer el cuerpo

Esta receta local enumera los campos técnicos. Usa solo archivos que estés autorizado a analizar. La salida sigue siendo privada y puede contener direcciones de correo o identificadores.

```bash
python3 - evidencia.eml <<'PY'
import sys
from email import policy
from email.parser import BytesParser
with open(sys.argv[1], "rb") as f:
    m = BytesParser(policy=policy.default).parse(f)
for k in ("Received", "Authentication-Results", "Received-SPF",
          "DKIM-Signature", "Return-Path", "X-Authenticated-Id"):
    for value in m.get_all(k, []):
        print(f"{k}: {value}")
print("MIME:", m.get_content_type())
print("Adjuntos:", len(list(m.iter_attachments())))
PY
```

Distingue el último servidor externo registrado por tu proveedor de correo del salto anterior. No confíes en cabeceras arbitrarias añadidas por el remitente. 

### Paso 3: DNS y RDAP

Sustituye las variables por indicadores públicos concretos extraídos de tu propia muestra. Las IP de ejemplo están reservadas para documentación; no son indicadores de compromiso.

```bash
domain="example.invalid"
selector="example"
ip="192.0.2.1"
dig +short TXT "$domain"
dig +short TXT "_dmarc.$domain"
dig +short TXT "$selector._domainkey.$domain"
dig +short MX "$domain"
dig +short -x "$ip"
```

Consulta RIPE RDAP o el registro regional correspondiente para conocer responsables de recursos, y RIPEstat para ASN/prefijo. Verifica DKIM con una implementación que preserve los bytes y respete RFC 6376. Un resultado que falla en una exportación modificada no prueba necesariamente que el correo fuera falsificado en origen.

### Paso 4: correlación y respuesta

- Busca frases no identificables del mensaje y consulta fuentes de alertas oficiales.
- Si el mensaje contiene una dirección Bitcoin, consulta un explorador público en modo lectura. No transfieras fondos.
- Registra fuente, fecha, observación y nivel de confianza. Separa indicio de hipótesis.
- Reporta por canales oficiales, entrega el original de forma privada solo cuando corresponda y no publiques datos de la víctima.

## 8. Guía para cualquier persona que reciba este mensaje

1. No pagues, no respondas y no abras enlaces ni archivos.
2. Que conozcan tu nombre, RUT o dirección no demuestra que hayan hackeado tu computador; pueden haber obtenido datos anteriormente expuestos.
3. Conserva el correo original y repórtalo como fraude a tu proveedor.
4. Revisa sesiones de correo y redes; verifica autenticación multifactor y cambia contraseñas comprometidas o reutilizadas.
5. Si sospechas un compromiso real o amenazas persisten, solicita ayuda especializada y denuncia por los canales oficiales.
6. No sientas vergüenza por pedir ayuda. El miedo y la urgencia son parte central de la estafa.

Si recibiste un mensaje comparable en Chile, puedes consultar la guía de ANCI o buscar filtraciones que afecten a tu propia cuenta mediante su servicio Ciberlupa. No entregues datos personales a páginas desconocidas.

## 9. Fuentes

- [RFC 6376: DomainKeys Identified Mail](https://www.rfc-editor.org/rfc/rfc6376)
- [RFC 7208: SPF](https://www.rfc-editor.org/rfc/rfc7208)
- [RFC 7489: DMARC](https://www.rfc-editor.org/rfc/rfc7489)
- [RIPE Database](https://www.ripe.net/manage-ips-and-asns/db/)
- [RIPEstat](https://stat.ripe.net/)
- [Google Public DNS, API de consultas JSON](https://developers.google.com/speed/public-dns/docs/doh/json)
- [Mempool explorador](https://mempool.space/)
- [Microsoft: nivel de confianza de spam](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/spam-confidence-levels)
- [CSIRT: alerta sobre sextorsión por correo (2022)](https://csirt.gob.cl/documents/2617/8FPH22-00681-01.pdf)
- [ANCI: procedimiento para adjuntar EML y cabeceras](https://anci.gob.cl/ciberconsejos/procedimiento-para-adjuntar-un-archivo-eml-y-cabecera/)
- [ANCI: Ciberlupa](https://anci.gob.cl/ciberlupa/)
- [Reporte público en AskChile](https://www.reddit.com/r/AskChile/comments/1yr5ode/esto_es_real/)
- [Chainabuse: reportes de sextorsión](https://chainabuse.com/de/category/sextortion)

## 10. Conclusión y próximos pasos

Una investigación defensiva puede verificar la infraestructura y el contenido firmado sin identificar al atacante. La trazabilidad depende de evidencias confiables, de cooperación de proveedores y de actividad pública verificable. Se recomienda facilitar la denuncia responsable, documentar hallazgos nuevos y actualizar este caso únicamente cuando haya información comprobada.

**Estado de la investigación:** OSINT pasivo completado a fecha 29-12-2026; seguimiento puntual de la dirección y eventuales consultas a proveedores pendientes. No se afirma que haya existido un acceso a los dispositivos. Al cierre de esta edición no se han enviado reportes a los proveedores.


---

**Política de información:** el original y los indicadores individualizados se conservan fuera del repositorio y de su historial de Git. La investigación y su documentación contaron con asistencia de IA; las conclusiones distinguen resultados verificables de hipótesis.
