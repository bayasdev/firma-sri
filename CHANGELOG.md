# Registro de cambios

## 1.0.2

El README incluye un ejemplo de firma y verificación con un certificado de prueba y un enlace al sitio de la biblioteca. El repositorio ahora está en la organización Fiscalbase. El archivo de bloqueo actualiza `node-forge` a 1.4.4. No cambia la API ni el perfil de firma.

## 1.0.1

Sin cambios en el código de la librería.

- La licencia fecha el copyright en 2026, el año en que se publicó.
- La publicación sale de tres trabajos con un solo permiso cada uno y espera la aprobación del autor.

## 1.0.0

Primera versión.

- `signXml` firma un comprobante electrónico del SRI con un certificado `.p12`: una firma XAdES-BES envuelta, con RSA-SHA1 como especifica la ficha técnica, o con RSA-SHA256.
- `verifySignature` comprueba la firma de un comprobante y devuelve el certificado que lo firmó y la hora de la firma.
- `readCertificate` lee de un `.p12` el titular, su RUC y su cédula, la entidad de certificación y la vigencia. `certificateHolds` dice si el certificado identifica a un RUC.
- `createSelfSignedCertificate`, en `firma-sri/testing`, crea un certificado autofirmado para pruebas.
