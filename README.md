# Cifrix

**Transformación irreversible de datos, directamente en tu navegador.**

Cifrix es un proyecto experimental de Pxio que transforma textos, archivos y carpetas mediante un algoritmo propio de un solo sentido. No requiere cuentas, contraseñas ni un servidor de procesamiento.

[**Abrir Cifrix**](https://cifrix-tau.vercel.app)

## Características

- Procesamiento local en el navegador.
- Algoritmo experimental con estado interno de 256 bits.
- Aleatoriedad generada mediante Web Crypto.
- Alfabeto silábico propio para resultados de texto.
- Formato de salida binario con extensión `.cifrix`.
- Lectura de archivos por streaming.
- Interfaz oscura con diseño squircle.

## Modos

| Modo | Entrada | Salida |
| --- | --- | --- |
| Texto | Texto escrito o pegado | Texto en formato silábico |
| Archivo | Un archivo | Archivo `.cifrix` |
| Carpeta | Una colección de archivos | Un único archivo `.cifrix` |

## Cómo funciona

1. Inicializa un estado de ocho palabras de 32 bits.
2. Incorpora el dominio de operación y 32 bytes aleatorios generados mediante `crypto.getRandomValues()`.
3. Absorbe la entrada mediante operaciones de mezcla, XOR, rotaciones y multiplicaciones.
4. Finaliza el estado y genera una salida de longitud variable.
5. Representa la salida como sílabas o como datos binarios, según el modo.

El azar interno no se incluye explícitamente en la salida. Por ello, transformar dos veces la misma entrada puede producir resultados diferentes.

El alfabeto textual combina 16 consonantes y 4 vocales, formando 64 sílabas que representan seis bits cada una.

## Uso

1. Selecciona Texto, Archivo o Carpeta.
2. Introduce los datos que deseas transformar.
3. Pulsa **Cifrar**.
4. Copia el resultado o descarga el archivo generado.

> [!WARNING]
> Cifrix no ofrece una función de descifrado. Conserva siempre los originales si necesitas recuperarlos. No utilices el resultado como copia de seguridad.

## Seguridad y alcance

Cifrix es una transformación experimental similar a una función hash aleatorizada con salida extensible, no un sistema de cifrado reversible convencional.

El algoritmo propio no cuenta con una auditoría criptográfica independiente. Un estado de 256 bits no implica automáticamente 256 bits de seguridad. El formato silábico es una representación de datos, no una garantía adicional de seguridad.

No se recomienda utilizar Cifrix como sustituto de algoritmos criptográficos establecidos, para proteger secretos de alto valor, verificar integridad o almacenar contraseñas.

## Desarrollo local

Requisitos: Node.js 20 o superior y npm.

```bash
git clone https://github.com/PxioAccount/Cifrix.git
cd Cifrix
npm install
npm run dev
```

Para generar y previsualizar la versión de producción:

```bash
npm run build
npm run preview
```

La compilación se genera en `dist/`.

## Tecnologías

- React 18
- TypeScript
- Vite 5
- Tailwind CSS 4
- Lucide React
- Web Crypto API

## Despliegue

El proyecto está preparado para compilarse con Vite y publicarse en Vercel.

- Comando de compilación: `npm run build`
- Directorio de salida: `dist`

## Licencia

Consulta el archivo [LICENSE](LICENSE) del repositorio.

---

**Cifrix · Un proyecto de Pxio**
