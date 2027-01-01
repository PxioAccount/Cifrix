# Cifrix

Sistema de cifrado propio e irreversible. Pones un texto, un archivo o una carpeta entera, y sale cifrado. No hay vuelta atrás.

> **IRREVERSIBLE TOTAL**
> Ni Cifrix puede descifrar lo que cifra. Si necesitas el original, guarda una copia antes.

## Qué hace

| Modo | Qué entra | Qué sale |
| --- | --- | --- |
| Texto | Texto escrito o pegado | Texto cifrado listo para copiar |
| Archivo | Un archivo cualquiera | Un archivo `.cifrix` |
| Carpeta | Una carpeta completa | Un solo archivo `.cifrix` con todo |

## Qué no hace

- No descifra. No hay botón, modo ni opción para revertirlo.
- No pide contraseña.
- No usa Base64 ni codificaciones estándar. El cifrado, el formato y el alfabeto de salida son propios de Cifrix.
- No sube nada a ningún servidor. Todo pasa local, en tu navegador.

## Cómo se usa

1. Elige el modo: **Texto**, **Archivo** o **Carpeta**.
2. Escribe el texto, o suelta el archivo o la carpeta.
3. Pulsa **Cifrar**.
4. Copia el resultado o descarga el archivo `.cifrix`.

Eso es todo. Sin cuentas, sin contraseña y sin pasos extra.

## Formato `.cifrix`

Los archivos y carpetas cifrados se descargan con extensión `.cifrix` y formato propio. El texto cifrado tampoco lleva encabezado ni prefijo: empieza directo con el cifrado.

Pegar un resultado de Cifrix en un descifrador de Base64 no da nada, porque no es Base64.

## Diseño

- Todo squircle: tarjetas, botones, pestañas, campos y zonas de soltado.
- Logo propio dentro de marco squircle.
- El favicon es exactamente el mismo logo, con su marco completo.
- Modo oscuro, animaciones sutiles y aspecto serio.

## Ejecutarlo

Abre el archivo HTML en el navegador y ya funciona. No necesita instalar nada ni conexión a internet.

También se puede publicar tal cual, por ejemplo en GitHub Pages.

## Aviso importante

Cifrix no borra tus archivos originales, pero el resultado cifrado no se puede revertir de ninguna forma. Si borras el original, se perdió.

Úsalo solo cuando de verdad quieras que algo no se pueda recuperar.

## Preguntas rápidas

**¿Se puede descifrar con otro programa?**
No. La transformación es de un solo sentido y con formato propio.

**¿Y si me arrepiento?**
No hay forma de volver. Por eso la interfaz marca **IRREVERSIBLE** antes de cifrar.

**¿Funciona sin internet?**
Sí, todo se procesa en local.

**¿Guarda mis archivos en algún sitio?**
No. Nada sale de tu navegador.
