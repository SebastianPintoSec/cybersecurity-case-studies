# Cybersecurity Case Studies

**Investigaciones defensivas, Threat Intelligence y concientización aplicada.**  
**Defensive security research, threat intelligence, and practical security awareness.**

Portafolio de estudios de caso sobre amenazas reales, orientado al análisis técnico, la documentación reproducible y la prevención de incidentes.

## Investigaciones

| Caso | Descripción | Técnicas empleadas |
|---|---|---|
| [OSINT-001 · Anatomía de un correo de falsa sextorsión](cases/001-email-sextortion/README.md) | Estudio de una amenaza por email recibida en Chile en diciembre de 2026. | SMTP, SPF, DKIM, DMARC, DNS, RDAP/BGP, blockchain, correlación OSINT |
| [OSINT-002 · Una falsa notificación de Spotify con un correo oculto dentro](cases/002-spotify-payment-phishing/README.md) | Suplantación de Spotify, URL acortada y boletín oculto en HTML. | SMTP, DKIM, DNS, extracción MIME/HTML, redirecciones |
| [OSINT-003 · Alerta falsa de wallet y redirecciones de marketing](cases/003-wallet-suspension-phishing/README.md) | Falso bloqueo de wallet, doble firma y dominio de destino recién registrado. | DKIM, ARIN RDAP, BGP, DNS, análisis estático de URL anidada |
| [OSINT-004 · Suplantación de DocuSign y contenido alojado en Arweave](cases/004-docusign-arweave-phishing/README.md) | Solicitud de firma sospechosa, autenticación válida al recibir y recurso HTML identificado mediante metadatos. | SMTP, WHOIS/ASN, DNS, DKIM, extracción de URL, GraphQL de Arweave |

## Enfoque

- Preservar y verificar evidencia sin poner en riesgo a las personas involucradas.
- Separar hechos comprobados, hipótesis y limitaciones.
- Aplicar técnicas de investigación pasiva y reproducibles.
- Documentar hallazgos técnicos con fuentes y recomendaciones de mitigación.
- Transformar cada caso en material de formación accesible.

## Alcance ético y privacidad

Los casos se enmarcan en investigación defensiva sobre material legítimamente recibido o autorizado. No se publica evidencia original, información personal, credenciales ni indicadores que puedan identificar a una víctima. La identificación de una infraestructura no implica responsabilidad penal de sus titulares o proveedores.

No se realizan accesos no autorizados, explotación de sistemas ni interacción con los responsables de las amenazas. Los reportes externos y la divulgación se evalúan de forma responsable.

## Autor

**Sebastián Pinto** · Ingeniería en Informática y Ciberseguridad  
Redes, infraestructura, seguridad y coordinación de proyectos.

[Portafolio profesional](https://sebastianpintosec.github.io/professional-portfolio/) · [GitHub](https://github.com/SebastianPintoSec)

---

**English summary:** A collection of real-world, privacy-preserving defensive investigations, focusing on forensic evidence, threat intelligence, reproducible methodologies, and public education. Case reports are currently written in Spanish.
