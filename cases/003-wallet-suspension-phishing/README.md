# OSINT-003 | Alerta falsa de wallet y redirecciones de una plataforma de marketing

**Estudio de caso defensivo · Chile · diciembre de 2026**  
Por Sebastián Pinto | Ingeniería en Informática y Ciberseguridad  
Versión 1.0 · 29 de diciembre de 2026 · Edición pública anonimizada.

## Resumen ejecutivo

Una alerta de correo aseguraba que una wallet había sido suspendida después de la vinculación de una cuenta de Telegram desconocida. El botón principal invitaba a recuperarla de inmediato. El dominio del remitente correspondía a una actividad comercial ajena a servicios de wallet.

El mensaje se entregó mediante una plataforma de email marketing y contaba con doble firma DKIM. El enlace principal, analizado en local, contenía dos capas de redirección hacia un dominio que había sido registrado aproximadamente 26 horas antes de recibir el mensaje. A la fecha de análisis, dicho dominio figuraba en client hold y no resolvía en DNS.

No se visitó el destino: se desconoce el contenido alojado y no hay evidencia aportada de un compromiso real de wallet, robo de credenciales ni pagos.

### Hallazgos

| Evidencia | Resultado |
|---|---|
| Remitente | Dominio ajeno al supuesto servicio financiero. |
| Infraestructura | IP asignada a una plataforma de marketing legítima, observada por Microsoft; no revela IP humana. |
| Autenticación | SPF PASS, dos DKIM PASS, DMARC PASS en Microsoft. |
| Firma verificada en local | Ambas firmas de encabezados correctas; hash del cuerpo exportado no coincide. |
| URL principal | Safe Links → tracking → dominio externo indicado. |
| Registro del dominio | Nueva inscripción unas 26 horas antes de la recepción; client hold y NXDOMAIN al investigar. |
| Clasificación | Alta confianza en falsa alerta/suplantación aparente; impacto o fraude consumado no demostrado. |

## 1. Alcance

Análisis defensivo pasivo de un EML legítimamente recibido. Se preservó y calculó SHA-256 sobre los bytes exportados. El original, correo, identificadores, firmas, datos únicos del mensaje y URLs individualizadas quedan fuera del repositorio. El HTML se decodificó sin descargar imágenes ni navegar a un enlace.

- Tamaño aproximado: 22,5 KB.
- Tipo MIME: text/html, quoted-printable.
- 4 encabezados Received.
- Dos enlaces y dos imágenes; una imagen de 1 × 1 píxel.
- Sin adjuntos ni etiquetas script, form o iframe observadas.

## 2. Infraestructura del envío

```mermaid
flowchart LR
   A["Origen de cliente<br/>no consta"]
   A -. "no observado" .-> B["Plataforma de email marketing<br/>bloque asignado en EE. UU."]
   B -->|"TLS 1.2"| C["Microsoft EOP<br/>SPF PASS / DKIM PASS ×2 / DMARC PASS"]
   C --> D["Correo no deseado<br/>SCL 8 registrado"]
```

La IP de entrega pertenece, según ARIN RDAP, a un bloque de una plataforma de email marketing. RIPEstat muestra el prefijo /24 anunciado por AS395954. El proveedor del ASN y el titular del bloque deben tratarse como roles distintos. Las cabeceras de campaña (X-Mailer, Precedence bulk, List-ID, Feedback-ID, List-Unsubscribe) y la firma doble son consistentes con uso de una plataforma de envío comercial.

No existe un Received anterior que revele una IP de origen del cliente. Tampoco se ha determinado si fue un usuario legítimo, una cuenta comprometida, un tercero autorizado o alguna otra modalidad de abuso. No se atribuye conducta delictiva al proveedor de marketing ni al titular del dominio de envío.

## 3. Autenticación: dos firmas, misma limitación del cuerpo

| Control | Resultado recibido |
|---|---|
| SPF | PASS para el dominio de envelope asociado al remitente |
| DKIM | PASS para el dominio de marca remitente; PASS para dominio del proveedor de envío |
| DMARC | PASS, alineación con el dominio realmente usado en From |
| Composite Authentication | PASS |

Las dos firmas del mensaje declaraban RSA-SHA256 y la misma canonicalización relaxed/relaxed. Se consultaron sus selectores DNS y se verificaron localmente las firmas RSA de las cabeceras seleccionadas y del valor bh con OpenSSL. Ambas dieron `Verified OK`.

Al comparar el SHA-256/Base64 del cuerpo MIME exportado con el valor bh de las firmas, el resultado **no coincidió**. Por lo tanto, la verificación local integral DKIM del cuerpo exportado no se cumple. Microsoft había registrado PASS a la recepción. La reescritura de URLs de Safe Links está presente en el archivo y es una posible explicación de la discrepancia, sin demostrar el momento o causa exacta de todo cambio de contenido.

No confundir una firma de encabezados válida con integridad del cuerpo ni con legitimidad del pretexto de seguridad.

## 4. Análisis de la URL sin abrirla

```mermaid
flowchart TD
    A["Botón Recover My Wallet"] --> B["Envoltorio Safe Links de Microsoft"]
    B -->|"parámetro url"| C["Dominio de tracking de envío"]
    C -->|"parámetro u"| D["Dominio de destino indicado<br/>ajeno a la wallet"]
    D -. "sin visita, no se verificó respuesta HTTP" .-> E["Contenido desconocido"]
```

El destino se obtuvo únicamente por análisis de atributos href y decodificación de parámetros de consulta; no se emitió una solicitud HTTP al enlace malicioso. No publicar la ruta exacta ni los valores de tracking.

También se encontró un enlace de desuscripción y una imagen remota de 1 × 1 píxel coherente con técnicas de seguimiento de aperturas. No se cargó la imagen y no se conoce qué registros de tracking existieron.

El uso de Safe Links o de un servicio comercial de redirecciones no vuelve confiable una URL. Cada capa tiene una función distinta; el dominio subyacente al botón debe evaluarse por separado.

## 5. RDAP del dominio final

Se consultó el registro autoritativo de dominios .com, no el sitio sospechoso.

| Dato | Resultado |
|---|---|
| Antigüedad al recibir el mensaje | 25 horas y aproximadamente 46 minutos |
| Estado al 29-dic-2026 | client hold y restricciones de actualización/transferencia |
| Servidores indicados | Nameservers de suspensión |
| Consulta DNS A al 29-dic | NXDOMAIN |

El resultado indica que el dominio no resolvía al momento de la consulta, compatible con la suspensión registrada. No se sabe el motivo de la suspensión, cuándo comenzó exactamente, si hubo actividad previa ni quién registró el dominio. Un dominio reciente por sí solo no prueba fraude; es la combinación con el pretexto, origen y destino del botón lo que justifica la sospecha.

## 6. Metodología reproducible

1. Exportar un EML de una fuente autorizada y calcular un hash del original.
2. Examinar From, Return-Path, Received, Authentication-Results, encabezados de lista y firmas.
3. Separar infraestructura de envío de atribución. Una IP de relay no identifica al cliente que inició una campaña.
4. Decodificar el cuerpo MIME y enumerar href/src localmente.
5. Analizar URIs y parámetros con un parser; no seguir redirecciones HTTP. Reconocer cuándo la última URL aún es solo una pista.
6. Consultar el registro regional de IP, BGP y el registro autoritativo de dominios. Registrar fechas de consulta y estados actuales.
7. Verificar DKIM sobre bytes y claves públicas; separar firma de encabezados de coincidencia de bh.
8. Documentar el nivel de confianza, redactar informes y reportar en canales oficiales. Proteger todos los identificadores de destinatarios.

## 7. Lecciones y respuesta

- Un mensaje que afirma que tu wallet está bloqueada puede intentar que entregues voluntariamente el control que dice querer proteger.
- Consulta el estado de la cuenta desde tu app conocida. No pulses el botón ni el enlace para cancelar suscripción en un correo sospechoso.
- No compartas claves privadas, frases de recuperación o códigos, ni firmes transacciones inesperadas.
- Si ya entregaste datos o autorizaste algo, solicita asistencia por el servicio oficial, revisa sesiones y denuncia el fraude.
- Para SecOps, documenta la URL exacta de forma privada y analiza las redirecciones sin ejecutar contenido. Considera el abuso de servicios de envío legítimos y evita bloquear indiscriminadamente todo un proveedor de hosting.

## 8. Comparación con los dos casos anteriores

| Caso | Acción solicitada | Técnica observada |
|---|---|---|
| [001](../001-email-sextortion/README.md) | Pago en Bitcoin | Extorsión personalizada, SMTP autenticado, blockchain sin movimientos al consultar. |
| [002](../002-spotify-payment-phishing/README.md) | Gestionar pago | Suplantación visual, enlace acortado, newsletter oculto. |
| 003 | Recuperar wallet | Doble firma DKIM, seguimiento de campaña, destino anidado recién registrado. |

Los tres mensajes superaron SPF, DKIM y DMARC según el receptor. No hay evidencia de que formen parte de una misma organización o campaña.

## 9. Referencias

Consultadas el 29-12-2026:
- [ARIN RDAP](https://www.arin.net/resources/registry/whois/rdap/)
- [RIPEstat](https://stat.ripe.net/)
- [ICANN: códigos de estado de dominio](https://icann.org/epp)
- [Verisign: RDAP](https://www.verisign.com/en_US/domain-names/registration-data-access-protocol/index.xhtml)
- [Maestra: documentación de campañas de email](https://developers.maestra.io/page/mailings)
- [Microsoft: Safe Links](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/safe-links-about)
- [Microsoft: autenticación de correo](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/email-authentication-about/)
- [RFC 6376: DKIM](https://www.rfc-editor.org/rfc/rfc6376)

## 10. Cierre

Este caso demuestra el valor de separar la infraestructura legítima de envío, el propósito del mensaje y el dominio del destino indicado. No se efectuó una transacción, no se accedió a un sitio sospechoso y no se demostró captura de credenciales ni una relación operativa con los otros casos.

Investigación y documentación con asistencia de IA. Indicadores individualizados conservados bajo custodia privada.