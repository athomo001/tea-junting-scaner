// Package configs embebe (go:embed) los archivos de configuración estática
// de tjscan (spec/02-arquitectura.md) para que el binario quede autocontenido
// — sin archivos externos que montar en la imagen Docker. Vive en la raíz
// del módulo (no dentro de internal/) porque go:embed no puede referenciar
// archivos fuera del árbol de directorios del paquete que los embebe, y
// spec/02 ya fija /configs/ como carpeta de nivel superior.
package configs

import _ "embed"

// PortsDefaultYAML es el contenido crudo de ports.default.yaml — parseado
// por internal/scanner/profiles.go (spec/05-reglas-de-negocio.md, "Escaneo
// activo: puertos y perfiles").
//
//go:embed ports.default.yaml
var PortsDefaultYAML []byte

// TechnologiesJSON es el contenido crudo de technologies.json — parseado por
// internal/checks/techfingerprint.go (spec/07-superficie-de-amenaza.md,
// secciones H y L).
//
//go:embed technologies.json
var TechnologiesJSON []byte
