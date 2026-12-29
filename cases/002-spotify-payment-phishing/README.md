# OSINT-002 | Una falsa notificación de Spotify con un correo oculto dentro

**Estudio de caso defensivo · Chile · diciembre de 2026**  
Por Sebastián Pinto | Ingeniería en Informática y Ciberseguridad  
Versión 1.0 · 29 de diciembre de 2026 · Edición pública anonimizada.

## Resumen ejecutivo

Se analiza un correo real que aparentaba informar de un fallo de cobro de Spotify Premium y solicitaba gestionar el método de pago. A simple vista, incluía imágenes y enlaces de la marca, pero la acción principal conducía a un acortador de enlaces ajeno al servicio. En el código HTML estaba además oculto un newsletter completo de otra marca.

El caso permite estudiar un mecanismo distinto del [OSINT-001](../001-email-sextortion/README.md): phishing de suplantación de marca, con autenticación SMTP, redirecciones y contenido HTML oculto.

> Un mensaje puede superar SPF, DKIM y DMARC y seguir siendo sospechoso. La autenticación no valida la identidad visual de una marca ni el destino de sus botones.

### Hallazgos

| Evidencia | Observación |
|---|---|
| Correo SMTP | Relay externo registra una sesión ESMTPSA. |
| Autenticación | SPF y DMARC FAIL en cabeceras previas; PASS de SPF, DKIM y DMARC en el receptor Microsoft. |
| Criptografía | Firma RSA de encabezados válida con clave DNS; hash del cuerpo exportado no coincide con el firmado. |
| URL principal | Microsoft Safe Links envuelve un acortador dinámico no perteneciente a Spotify. |
| HTML | 29 enlaces, 15 imágenes; 19 enlaces y 13 imágenes en un div oculto con otro correo reenviado. |
| Destino final | No verificado, deliberadamente no visitado. |
| Clasificación | Alta confianza en suplantación aparente; robo de credenciales o datos financieros es hipótesis, no un hecho comprobado. |

## 1. Alcance ético y adquisición

Se recibió una muestra legítimamente y se descargó en formato EML. Se analizó offline, sin ejecutar el contenido ni visitar enlaces sospechosos, sin cargar imágenes remotas ni contactar a la infraestructura implicada. No se efectuaron pruebas de acceso, explotación o conexión a sistemas de clientes.

Se preservó el archivo exportado y se calculó SHA-256. El original, su hash, direcciones exactas, identificadores y tokens de seguimiento permanecen fuera del repositorio. No se reproducen datos de destinatarios ni terceros contenidos en HTML oculto.

- Tamaño del EML: aproximadamente 101 KB.
- Estructura MIME: multipart/alternative con una parte HTML Base64.
- 5 encabezados Received.
- Sin adjuntos.

## 2. Reconstrucción de transporte

```mermaid
flowchart LR
  A["Cliente SMTP indicado<br/>AS36925 / Marruecos"] -. "ESMTPSA<br/>Salto a corroborar" .-> B["Relay Postfix<br/>SPF / DMARC FAIL reportados"]
  B --> C["Relay AS53589<br/>Registro en Francia"]
  C -->|"SMTP TLS 1.3"| D["Microsoft EOP<br/>SPF / DKIM / DMARC PASS"]
  D --> E["Buzón Outlook"]
```

El primer salto externo indica SMTP autenticado. RDAP y RIPEstat identifican los recursos y sus prefijos en una red de telecomunicaciones de Marruecos y una red de hosting registrada en Francia. Estas son referencias de infraestructura, no evidencias de ubicación o identidad de una persona. El nombre SMTP declarado por el cliente es controlable por el emisor y no se utiliza para atribución.

El relay de entrega tiene mayor confianza porque lo registra Microsoft. El salto anterior precisa corroboración mediante logs del operador. Se observaron X-Spam: Yes y SCL 1 en sistemas diferentes. El registro de entrega inicial de Microsoft indicaba bandeja de entrada; durante la investigación la muestra estaba en correo no deseado. No se determinó el motivo de ese cambio.

## 3. Por qué pasa de FAIL a PASS

| Control | Relay, según cabeceras originales | Microsoft EOP |
|---|---|---|
| SPF | FAIL | PASS |
| DKIM | Firma del servidor | PASS |
| DMARC | FAIL | PASS |
| Composite Authentication | No consta | PASS |

SPF se comprueba respecto a la IP que efectúa la conexión SMTP. Se trata de dos puntos de observación distintos: una IP cliente y un servidor de salida. El DNS vigente autorizaba explícitamente al relay para enviar por el dominio del remitente. DMARC tenía una política p=none. 
   
El SPF/DKIM/DMARC exitoso autentica el dominio usado para remitir, que en esta muestra no era el dominio oficial de Spotify. La suplantación no requiere necesariamente falsificar el From de la marca: puede utilizar otro dominio y copiar solo su identidad visual.

### Verificación local: diferencia importante respecto al caso anterior

- Se consultó el selector DKIM en DNS y se importó su clave pública RSA.
- Se verificó la firma de los encabezados indicados en h= y del valor bh con OpenSSL. Resultado: `Verified OK`.
- Se canonicalizó el cuerpo MIME exportado y calculó SHA-256/Base64. El resultado **no coincidía** con el bh firmado.

Esto valida criptográficamente los datos de encabezado seleccionados, pero **no** una verificación DKIM completa del cuerpo exportado. Microsoft había registrado PASS a la recepción. La exportación contiene enlaces reescritos por Safe Links, lo que es compatible con una modificación posterior del cuerpo. No se demostró que esa fuera la única causa de la discrepancia. Tampoco es evidencia por sí sola de una falsificación previa a la entrega.

## 4. Anatomía de los enlaces

```mermaid
flowchart TD
    A["Pretexto: problema de pago de Spotify"]
    A --> B["Botón Gestionar pago"]
    B --> C["Microsoft Safe Links<br/>parámetro url"]
    C --> D["Servicio externo de acortamiento dinámico"]
    D -. "Destino no consultado" .-> E["Página final desconocida"]
    A --> F["Otros enlaces e imágenes<br/>apariencia de marca"]
    A --> G["Div oculto<br/>newsletter de otra marca"]
```

El parámetro url se decodificó de forma local. El botón principal dirige a un dominio de un servicio de generación de QR dinámicos y redirección. Se confirmó esa función mediante documentación oficial, sin hacer peticiones al enlace particular. Una URL corta puede redirigir a un destino que no se deduce solo de su texto.

Otros recursos del cuerpo sí tienen apariencia de enlaces de marketing de Spotify y logos de la marca. No se navegó ninguno. La infraestructura Safe Links pertenece al receptor de correo: su presencia no significa que la URL de pago sea una página de Spotify.

## 5. Hallazgo principal: correo de relleno oculto

| Elemento | Cantidad |
|---|---:|
| Enlaces totales | 29 |
| Enlaces únicos | 28 |
| Imágenes totales | 15 |
| Enlaces dentro del bloque oculto | 19 |
| Imágenes dentro del bloque oculto | 13 |
| Fuera del bloque oculto | 10 enlaces, 2 imágenes |

El análisis estructural confirmó que el div oculto contiene otro mensaje reenviado de una marca de comercio minorista no relacionada con Spotify. Se detectó una promoción antigua y referencias legítimas ajenas a la supuesta incidencia de pago.

La existencia de contenido oculto es un hecho observado. Su finalidad como relleno/camuflaje ante sistemas de clasificación es una **hipótesis**. No se comprobó que tuviera éxito ni se atribuye el nivel SCL observado a ese elemento. El CSS de ocultación también tiene usos legítimos en preheaders y diseños móviles.

No se reproducen los datos o enlaces de ese newsletter porque pertenecen a terceros y no son necesarios para la investigación pública.

## 6. Procedimiento para investigar mensajes similares

1. Exportar el EML sin modificar y calcular un hash (macOS: shasum -a 256 evidencia.eml).
2. Inspeccionar las cabeceras y distinguir el servidor observado por el receptor de los saltos previos.
3. Decodificar MIME localmente con una biblioteca de email y usar un parser HTML estático. No renderizar el original en un navegador conectado.
4. Enumerar etiquetas de enlace, texto del botón y dominio del href. Si el receptor reescribe la URL, separar el envoltorio del destino indicado mediante un parser de URLs sin realizar peticiones.
5. Identificar bloques de contenido oculto y comparar su tema con el mensaje visible. No dar por hecho que todo contenido oculto es malicioso.
6. Consultar RDAP, BGP, DNS públicos y documentación oficial de los proveedores. Registrar fecha, alcance y limitaciones.
7. Verificar DKIM sobre los bytes originales o reconocer límites de una exportación modificada. Comparar bh y la firma de encabezados por separado.
8. Redactar el informe con hallazgos confirmados e hipótesis separadas. Reportar por canales oficiales.

### Matriz de confianza

| Afirmación | Confianza |
|---|---|
| El botón no utiliza un enlace directo de Spotify | Alta, extracción estática. |
| El correo contiene bloques HTML ocultos ajenos al aviso de pago | Alta, análisis local. |
| El relay de envío está registrado a un proveedor de hosting | Alta, RDAP y BGP. |
| El cliente anterior corresponde a la persona que envió el fraude | No demostrado. |
| Se utilizaron bloques de relleno para evadir filtros | Hipótesis razonable, no demostrada. |
| Hay un formulario falso o captura de tarjeta tras el acortador | No comprobado; no se visitó. |

## 7. Lecciones para usuarios y equipos SecOps

- Si llega un aviso de pago, abre la aplicación o el sitio oficial por tu cuenta. Evita los botones del email.
- Confirma el dominio real del remitente; los logos, diseños y HTTPS no aseguran legitimidad.
- Si el mensaje pide modificar un medio de pago, revisa el estado de la suscripción directamente con el proveedor.
- Reporta phishing y conserva evidencia. Si ya diste datos financieros, contacta a tu banco; si diste una contraseña, cámbiala y revisa las sesiones.
- En herramientas de correo empresarial, utiliza controles combinados de identidad, análisis de URLs, detección de suplantación y educación. No confíes solo en SPF, DKIM, DMARC ni en un resultado SCL.
- Evita bloquear por completo dominios de acortamiento o ASN compartidos con una sola muestra. Investiga el enlace concreto y el abuso con las personas que administran el servicio.

## 8. Comparación con OSINT-001

| | Caso 001 | Caso 002 |
|---|---|---|
| Modalidad | Falsa extorsión | Suplantación de servicio |
| Objetivo aparente | Transferencia Bitcoin | Clic para actualizar un pago |
| Contenido | Texto plano | HTML Base64 con un bloque ajeno oculto |
| Mecanismo de validación | DKIM validado completamente en local | Firma de cabeceras válida, discrepancia en hash del cuerpo |
| Análisis adicional | Explorador blockchain | Extracción de URL sin navegación |

No hay evidencia de un operador común. Los casos se presentan como ejemplos separados de amenazas defensivas.

## 9. Fuentes

- [Spotify: identificar correos sospechosos](https://support.spotify.com/cl/article/spotify-email-legit/)
- [Microsoft: Safe Links](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/safe-links-about)
- [Microsoft: autenticación de correo](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/email-authentication-about/)
- [Microsoft: SCL](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/spam-confidence-levels)
- [QR Code Generator: dominios de URL corta](https://support.qr-code-generator.com/hc/es/articles/7664232533133--Por-qu%C3%A9-existen-URLs-cortas-diferentes-http-q-r-to-y-http-l-ead-me)
- [RIPE Database](https://www.ripe.net/manage-ips-and-asns/db/)
- [AFRINIC RDAP](https://www.afrinic.net/whois-rdap)
- [RIPEstat](https://stat.ripe.net/)
- [RFC 6376: DKIM](https://www.rfc-editor.org/rfc/rfc6376)

Consultas de redes y DNS realizadas el 29 de diciembre de 2026. Se omiten indicadores individualizados por privacidad y para evitar convertir el repositorio en un directorio de enlaces peligrosos.

## 10. Cierre

Caso OSINT pasivo. No se verificó el destino final ni una captura de credenciales. No se atribuye delito a un proveedor, ISP o particular; los hallazgos se limitan a esta muestra. Se recomienda reportar el correo y la URL concreta por canales oficiales y mantener la evidencia original bajo custodia privada.

Investigación y documentación realizadas con asistencia de IA; observaciones y resultados técnicos diferenciados de las inferencias.