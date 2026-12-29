# OSINT-004 | Suplantación de DocuSign y contenido alojado en Arweave

> Caso de investigación defensiva y pasiva · Sebastián Pinto · 29 de diciembre de 2026  
> Versión anonimizada para portafolio. Sin enlaces activos a recursos sospechosos ni datos de la víctima.

## Resumen ejecutivo

Un correo recibido el 20 de noviembre de 2026 simulaba una solicitud de firma de DocuSign. SPF, DKIM y DMARC habían pasado las verificaciones del receptor, pese a que el dominio real del remitente era ajeno a la marca. Dos enlaces reescritos por Microsoft Safe Links apuntaban al mismo recurso HTML en Arweave.

El objetivo fue documentar el proceso completo desde la preservación del mensaje hasta el análisis pasivo de metadatos del objeto alojado. La investigación fue ejecutada directamente por el investigador en Terminal de macOS, con apoyo de IA para revisar la metodología.

**Resultado:** sospecha fundada de phishing por suplantación de marca. No se abrió ni descargó el HTML del destino y no se verificó captura de credenciales, ejecución de código ni identidad del actor.

## 1. Metodología y herramientas

| Etapa | Herramientas | Resultado |
|---|---|---|
| Preservación | EML local, shasum | SHA-256 registrado |
| Ruta SMTP | Python, módulo email | Cinco saltos reconstruidos |
| Infraestructura | WHOIS, RIPEstat, dig | ASN, prefijo, DNS |
| Autenticación | Cabeceras, DNS, Python, OpenSSL | SPF/DKIM/DMARC y firma RSA revisados |
| Enlaces | HTMLParser, urllib.parse | Dos enlaces, un destino subyacente |
| Almacenamiento | GraphQL de gateway Arweave | Metadatos y objetos relacionados |
| Cierre | Informe técnico privado y versión anonimizada | Evidencia, hipótesis y límites separados |

## 2. Preservación y cronología

Se exportó el EML original de la carpeta de correo no deseado de Outlook y se calculó su SHA-256. El mensaje original y el hash exacto se conservan de forma privada. El hash garantiza una referencia de integridad para esa copia, no la autenticidad del remitente.

La lectura cronológica de Received permitió reconstruir cinco saltos. El primero declara una sesión autenticada (ESMTPSA) hacia un relay Postfix; el servicio Microsoft de protección de correo registra directamente la llegada desde dicho relay. Los restantes corresponden a infraestructura interna de Microsoft.

| Momento (UTC) | Hecho |
|---|---|
| 29-08-2026 09:22:40 | Fecha indexada del recurso HTML en Arweave |
| 20-11-2026 22:59:33 | Primer salto declarado, SMTP autenticado |
| 20-11-2026 22:59:36 | Recepción del relay externo por Microsoft |
| 20-11-2026 22:59:40 | Último salto interno observado |
| 29-12-2026 | Investigación y cierre de análisis pasivo |

```text
IP pública previa (declarada)
        │ ESMTPSA / Postfix
        ▼
Relay de hosting (observado por el receptor)
        │ SMTP con TLS
        ▼
Microsoft Exchange Online Protection
        │ tránsito interno
        ▼
Buzón del destinatario
```

Las cabeceras previas a la frontera de confianza deben corroborarse con registros del relay. No permiten identificar por sí solas a quien envió el correo.

## 3. Infraestructura de red

| Elemento | ASN observado | Asignación administrativa |
|---|---|---|
| Red de la IP previa | AS8075 | Microsoft Corporation |
| Red del relay externo | AS207333 | Hoster.KZ |

El DNS directo e inverso del relay era coherente durante la pesquisa. Ambas IP eran públicas, de bloques diferentes. Una dirección privada observada en el tránsito correspondía a infraestructura receptora interna, no al origen del correo.

WHOIS identifica al titular del bloque y RIPEstat muestra el prefijo/ASN anunciado consultado. No acreditan ubicación física, VPN, usuario de una nube ni responsabilidad del proveedor. Se omiten las IP y nombres de host exactos en esta versión.

## 4. Autenticación: el dominio pasó, la marca no quedó acreditada

El nombre visible era DocuSign, mientras que From y Return-Path utilizaban un dominio ajeno a la marca. Microsoft reportó:

| Control | Resultado histórico |
|---|---|
| SPF | PASS |
| DKIM | PASS |
| DMARC | PASS |
| Composite authentication | PASS |

En la consulta DNS posterior se observó SPF que autorizaba el relay y DMARC con política p=none, así como el registro MX y la clave pública DKIM. Estos registros describen el momento de la consulta y no prueban la configuración histórica por sí solos.

La firma DKIM usaba RSA-SHA256 y canonicalización relaxed/relaxed. El ejercicio verificó independientemente con OpenSSL la firma RSA de las cabeceras seleccionadas y del valor bh firmado: **Verified OK**. Sin embargo, el hash calculado sobre el cuerpo de la copia exportada no coincidió con bh. Por tanto, no se obtuvo una validación DKIM integral de esa copia. La reescritura de enlaces y/o transformaciones durante la exportación podrían explicar la diferencia; no se confirmó una causa única.

**Lección:** SPF, DKIM y DMARC autentican aspectos de la procedencia y alineación del dominio. No prueban que el nombre visible represente a una marca legítima, ni evalúan por sí solos las intenciones de su contenido.

## 5. Extracción pasiva del destino

A partir del HTML del EML, el investigador extrajo dos enlaces a Microsoft Safe Links y decodificó el parámetro url de ambos. Apuntaban a un único identificador de recurso en un gateway de Arweave, sin parámetros en el destino. No se abrió el enlace ni se efectuó una solicitud al HTML sospechoso.

```text
Correo de supuesta firma
  → Enlace reescrito por Safe Links
    → Destino codificado en gateway Arweave
      → Objeto HTML (metadatos consultados)
```

La reescritura de protección no es una garantía de legitimidad del destino.

## 6. Metadatos de almacenamiento distribuido

Se consultó un índice GraphQL de un gateway Arweave para determinar los metadatos del objeto. Arweave es un sistema legítimo de almacenamiento persistente; el riesgo investigado corresponde al posible uso de contenido alojado para engañar a un destinatario.

| Campo | Valor |
|---|---|
| Tipo declarado | text/html |
| Tamaño indexado | 70.070 bytes |
| Fecha asociada al bloque | 29-08-2026 |
| Antigüedad cuando llegó el correo | 83 días |
| Agente de publicación declarado | arkb 1.1.61 |
| Tipo | file |
| Dirección publicadora / ID / File-Hash | Preservados en informe privado |

El análisis de la misma dirección publicadora devolvió diez objetos (primera página, con más resultados disponibles): siete manifiestos de 150 bytes y tres HTML. Dos de estos HTML tenían idéntico tamaño (279.585 bytes), el mismo agente declarado y hashes File-Hash declarados diferentes.

La correlación por dirección publicadora y metadatos es una pista técnica, no una prueba de que las publicaciones formen parte de una campaña maliciosa. El hash declarado no se verificó de manera independiente contra los archivos. Los manifiestos son índices de rutas, no necesariamente elementos sospechosos.

## 7. Evaluación y limitaciones

| Afirmación | Evaluación |
|---|---|
| El correo empleó la marca y un dominio distinto | Observado |
| Un relay externo se conectó al receptor | Observado en Received del receptor |
| La primera IP fue el origen humano del envío | No demostrado |
| Autenticación histórica y firma RSA de cabeceras | Registrada y verificada respectivamente |
| DKIM integral de EML exportado | No verificado: bh no coincide |
| Destino HTML de Arweave | Identificado por extracción y metadatos |
| Los restantes objetos estaban relacionados con una sola campaña | No demostrado |
| Página activa de captura, robo de datos o infección | No comprobado |

**Conclusión:** el caso se cierra como análisis pasivo de una probable suplantación de marca. No se atribuye responsabilidad a titulares de redes, al dominio utilizado, al operador de almacenamiento ni a personas. No se emitieron denuncias ni se realizaron interacciones con el contenido sospechoso.

## 8. Recomendaciones

- Preservar el EML y su integridad antes de examinarlo.
- Comprobar el dominio real y los resultados de autenticación, no solamente el nombre visible.
- Decodificar enlaces de manera local sin navegar a ellos.
- Emplear fuentes de registro de red y metadatos públicos; diferenciar observaciones e hipótesis.
- No abrir contenido desconocido en el equipo personal. Cualquier fase de análisis activo requeriría aislamiento y autorización adicional.
- Presentar los resultados públicamente sin datos personales ni indicadores que conduzcan directamente a recursos sospechosos.

## Referencias

- [RFC 5321 — SMTP](https://www.rfc-editor.org/rfc/rfc5321)
- [RFC 7208 — SPF](https://www.rfc-editor.org/rfc/rfc7208)
- [RFC 6376 — DKIM](https://www.rfc-editor.org/rfc/rfc6376)
- [RFC 7489 — DMARC](https://www.rfc-editor.org/rfc/rfc7489)
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html)
- [ar.io — Find data using GraphQL](https://docs.ar.io/build/access/find-data/)
- [ar.io — Browser sandboxing](https://docs.ar.io/build/advanced/sandboxing/)
- [Arweave — Permaweb](https://www.arweave.org/permaweb)

## English summary

This defensive case study documents a suspected DocuSign impersonation email that passed the receiving service's SPF, DKIM and DMARC checks. The investigator preserved the EML, reconstructed the SMTP route, profiled the networks through WHOIS/ASN/DNS and independently verified the DKIM header signature. The exported body's hash did not match the signed bh value, so full DKIM verification of that copy was not established. Offline link extraction identified an Arweave-hosted HTML object. Metadata-only GraphQL queries revealed its age and other objects associated with the publishing address. No suspicious HTML was retrieved or executed; credential theft, operator identity and common campaign attribution remain unverified. Sensitive indicators have been withheld from this public version.
