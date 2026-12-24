# xxe (A05 Security Misconfiguration): xxe

As of: 2026-12-24. Maps to CWE-611. OWASP API Security 2023: API8 (security misconfiguration).

## What it is
An XML parser resolves external entities or loads DTDs from the document it parses. A crafted upload (XML, SVG, DOCX, XLSX, SAML, SOAP) reads local files (`file:///etc/passwd`), reaches internal URLs (SSRF, cloud metadata), or exhausts memory (billion laughs). Java's built-in factories resolve external entities unless told not to, which is why the scanner flags a factory in any file that never hardens one.

## Fix (change class: local)
```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
f.setXIncludeAware(false); f.setExpandEntityReferences(false);
// SAXParserFactory, XMLInputFactory (SUPPORT_DTD false, IS_SUPPORTING_EXTERNAL_ENTITIES false),
// TransformerFactory and SchemaFactory each need the same treatment.
```
```python
import defusedxml.ElementTree as ET      # instead of xml.etree / minidom for untrusted input
tree = ET.fromstring(data)
# lxml: etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
```
```php
// PHP 8+ doesn't load external entities by default; never pass LIBXML_NOENT or LIBXML_DTDLOAD for untrusted XML
$doc->loadXML($xml, LIBXML_NONET);
```
```js
// libxmljs: parseXml(xml, { noent: false, dtdload: false, nonet: true }); prefer a parser without DTD support
```
- SVG uploads: rasterize or sanitize them server-side, and serve user SVGs from a separate origin with `Content-Disposition: attachment`.

## Verify
Rerun the scanner. Live: upload a document with `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/hostname">]><x>&e;</x>`; the response and logs never contain the file's contents, and the parser rejects the DOCTYPE.
