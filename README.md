<p align="center">
  <a href="https://fiscalbase.io/open-source/firma-sri"><img src="https://assets.fiscalbase.io/packages/firma-sri/banner.svg" alt="firma-sri · Fiscalbase" width="100%"></a>
</p>

# firma-sri

[Sitio de la biblioteca](https://fiscalbase.io/open-source/firma-sri)

Firma el XML de los seis comprobantes electrónicos de Ecuador con un archivo `.p12`. Verifica también los comprobantes recibidos: quién los firmó y si el contenido cambió. Todo ocurre en tu servidor.

[![npm](https://img.shields.io/npm/v/firma-sri)](https://www.npmjs.com/package/firma-sri) [![Descargas](https://img.shields.io/npm/dm/firma-sri)](https://www.npmjs.com/package/firma-sri) [![CI](https://github.com/fiscalbase/firma-sri/actions/workflows/ci.yml/badge.svg)](https://github.com/fiscalbase/firma-sri/actions/workflows/ci.yml) [![Licencia](https://img.shields.io/npm/l/firma-sri)](https://github.com/fiscalbase/firma-sri/blob/main/LICENSE)

[Firmar](#firmar) · [Verificar](#verificar) · [Revisar un certificado](#leer-un-certificado) · [Perfil XAdES](#qué-firma-exactamente)

## Instalación

```bash
npm install firma-sri
```

O con `pnpm add firma-sri`, `yarn add firma-sri` o `bun add firma-sri`.

Necesita Node.js 22.12 o posterior, porque firma con `node:crypto`. Se publica solo como módulo ES, y `require("firma-sri")` también lo carga. No funciona en el navegador.

## Prueba una firma local

Este ejemplo crea un certificado de prueba, firma un XML mínimo y comprueba la firma. No necesita credenciales ni produce una factura con validez tributaria.

```javascript
import { signXml, verifySignature } from "firma-sri";
import { createSelfSignedCertificate } from "firma-sri/testing";

const password = "solo-para-esta-prueba";
const p12 = createSelfSignedCertificate({ password });
const xml = '<factura id="comprobante"><prueba>1</prueba></factura>';
const firmado = signXml(xml, { p12, password });
const { signingTime } = verifySignature(firmado);
console.log(signingTime instanceof Date); // true
```

### ¿Solo firmar o también emitir?

| Si ya tienes el XML | Si tienes los datos de la venta |
| --- | --- |
| `firma-sri` añade la firma en tu servidor. Tú gestionas el envío al SRI, la autorización y la entrega. | Envía el pedido en JSON a la API de Fiscalbase. Fiscalbase firma el XML, lo presenta al SRI y te avisa por webhook cuando puedes entregar el XML y el PDF. |

<p align="center">
  <a href="https://fiscalbase.io/api-facturacion-electronica-sri-ecuador?utm_source=firma-sri&amp;utm_medium=readme&amp;utm_campaign=package-integration#peticion"><img src="https://assets.fiscalbase.io/packages/shared/invoicing-api.svg" alt="Fiscalbase: del pedido en JSON a la factura autorizada por el SRI" width="100%"></a>
</p>

[Probar la API de facturación en Sandbox](https://fiscalbase.io/api-facturacion-electronica-sri-ecuador?utm_source=firma-sri&utm_medium=readme&utm_campaign=package-integration#peticion). La biblioteca no requiere cuenta.

## Qué no hace

- No arma el XML del comprobante ni calcula la clave de acceso.
- No envía el comprobante al SRI ni consulta su autorización.
- No comprueba la cadena del certificado ni si fue revocado.

## API

Con un XML listo, usa `signXml`; con un comprobante recibido, usa `verifySignature`. Si estás aceptando un `.p12`, empieza por `readCertificate`.

### Firmar

#### `signXml(xml: string, certificado: { p12: Uint8Array; password: string }, opciones?: { algorithm?: "sha1" | "sha256" }): string`

Añade una firma XAdES-BES como último hijo de la raíz, sin reescribir el resto del XML. La raíz debe llevar `id="comprobante"`, como piden los esquemas del SRI.

```typescript
const firmado = signXml(xml, { p12, password });
```

Firma con RSA-SHA1, que es lo que especifica la ficha técnica (sección 6.8). Con `{ algorithm: "sha256" }` firma con RSA-SHA256.

Lanza un `DocumentError` cuando no puede firmar el documento, con el motivo en `reason`.

| `reason` | Qué falla |
| --- | --- |
| `"malformed"` | El XML no está bien formado. |
| `"doctype"` | Declara un `DOCTYPE`, cuyas entidades se firmarían como texto que nadie escribió. |
| `"root_id"` | La raíz no lleva `id="comprobante"`. |
| `"root_namespaces"` | La raíz declara espacios de nombres, que la firma heredaría. |
| `"already_signed"` | Ya lleva una firma. |
| `"trailing_content"` | Hay un comentario o una instrucción después de la etiqueta de cierre de la raíz. |

Lanza un `CertificateError` cuando no puede abrir el archivo `.p12`.

| `reason` | Qué falla |
| --- | --- |
| `"not_pkcs12"` | El archivo no es un PKCS#12. |
| `"wrong_password"` | La clave no abre el archivo. |
| `"no_private_key"` | El archivo no trae una clave privada con su certificado. |

`signXml` firma con cualquier certificado que el archivo contenga. No mira si caducó ni si su clave puede firmar. Eso lo dice `readCertificate`.

### Verificar

#### `verifySignature(xml: string): { certificate: CertificateInfo; signingTime: Date | null }`

Comprueba la firma de un comprobante y devuelve el certificado que lo firmó y la hora de la firma. Exige una sola firma, hija de la raíz, que cubra el documento entero y sus propiedades XAdES.

```typescript
try {
  const { certificate } = verifySignature(xml);
  certificateHolds(certificate, "1792146739001"); // true si lo firmó ese RUC
} catch (error) {
  // SignatureError: sin firma, alterado, o la firma no cubre el documento
}
```

La firma válida vincula el certificado con el contenido. Comprueba por separado la autorización del SRI y la confianza en la entidad emisora.

### Leer un certificado

#### `readCertificate(p12: Uint8Array, password: string): CertificateInfo`

Antes de guardar un `.p12`, revisa su titular, su vigencia y si la clave permite firmar. Estos datos salen del certificado, no de una consulta al SRI.

```typescript
const certificado = readCertificate(p12, password);
certificado.holder; // { ruc: "1792146739001", cedula: "1710034065" }
certificado.issuerName; // "Security Data"
certificado.notAfter < new Date(); // true si ya caducó
certificado.canSign; // false si su clave no puede firmar
```

| Campo | Qué es |
| --- | --- |
| `holder` | El RUC y la cédula del titular, de los campos propios de cada entidad de certificación. |
| `holderName` | El nombre del titular. |
| `holderIdentification` | La cédula del titular, o su RUC si el certificado no trae cédula. |
| `kind` | `"natural_person"`, o `"legal_representative"` cuando el titular representa a una empresa. `null` si el certificado no lo dice. |
| `issuerName` | La entidad de certificación como se la nombra: `"Security Data"`. |
| `subject`, `issuer` | Los nombres completos, en el formato de RFC 4514. |
| `serialNumber` | El número de serie, en hexadecimal. |
| `notBefore`, `notAfter` | Desde y hasta cuándo vale. |
| `canSign` | Si su clave puede firmar (RFC 5280, sección 4.2.1.3). |

#### `certificateHolds(certificado: CertificateInfo, ruc: string): boolean`

Dice si el certificado identifica a ese RUC: por su campo de RUC o, en una persona natural, por su cédula seguida de `001`.

### Un certificado de prueba

#### `createSelfSignedCertificate(opciones): Uint8Array`

Crea un `.p12` autofirmado para probar tu código sin un certificado real. No tiene valor legal y el SRI lo rechaza. Se importa aparte, de `firma-sri/testing`.

```typescript
import { createSelfSignedCertificate } from "firma-sri/testing";

const p12 = createSelfSignedCertificate({
  ruc: "1792146739001",
  password: "clave",
});
```

Acepta `commonName`, `ruc`, `cedula`, `validDays` (365 por defecto) y `now`.

## Qué firma, exactamente

El resultado contiene una `ds:Signature` dentro del comprobante (firma envuelta). Usa XAdES-BES 1.3.2 y Canonical XML 1.0 inclusivo, como la escribe el facturador gratuito del SRI.

- `SignedInfo` lleva tres referencias: el documento (`#comprobante`, con la transformación `enveloped-signature`), las propiedades firmadas de XAdES y el `KeyInfo`.
- `KeyInfo` lleva el certificado del titular, sin su cadena, y su clave pública como `RSAKeyValue`.
- `SigningTime` es la hora de la firma en Ecuador continental, al segundo: `2026-10-02T07:51:22-05:00`. El SRI rechaza una firma con fecha posterior a la suya, así que el reloj de tu servidor debe estar sincronizado.
- `X509IssuerName` sigue RFC 4514, con `EMAILADDRESS` en lugar de `E`, porque el verificador del SRI lee el nombre con `X500Principal` de Java.
- `X509SerialNumber` es el número de serie en decimal.

## In English

firma-sri signs the electronic documents (comprobantes electrónicos) of Ecuador's tax authority, the SRI, with a `.p12` certificate, and verifies the signature of the ones you receive. It writes the XAdES-BES signature the SRI's profile asks for, for all six document types.

```typescript
import { signXml, verifySignature } from "firma-sri";

const signed = signXml(xml, { p12, password });
const { certificate, signingTime } = verifySignature(signed);
```

It needs Node.js 22.12 or later. Function names, error reasons and messages are English. The API reference above applies as written.

## Contribuir

```bash
pnpm install
pnpm check        # formato, lint y código sin usar
pnpm check-types  # tipos
pnpm test         # pruebas
pnpm build        # compila a dist/
```

Las pruebas generan documentos, validan sus esquemas y comprueban las firmas con implementaciones independientes. Las que verifican con [xmlsec1](https://www.aleksey.com/xmlsec/) corren si lo tienes instalado (`brew install xmlsec1`, `apt install xmlsec1`). CI siempre las corre.

Cada cambio llega a `main` con un pull request. Las reglas del repositorio están en [AGENTS.md](https://github.com/fiscalbase/firma-sri/blob/main/AGENTS.md).

## Licencia

[Apache 2.0](https://github.com/fiscalbase/firma-sri/blob/main/LICENSE). Los esquemas con que se prueba (`tests/data/xsd`) son del [SRI](https://www.sri.gob.ec/facturacion-electronica), del [W3C](https://www.w3.org/TR/xmldsig-core/) y del [ETSI](https://uri.etsi.org/01903/v1.3.2/), y no se publican con el paquete.
