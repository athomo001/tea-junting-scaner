# 🌐 Tea Junting Scanner - Proyecto Completo

## 📁 Archivos del Proyecto

### Archivos Principales
- `web-locals.py` - Script principal del escáner
- `requirements.txt` - Dependencias mínimas (solo aiohttp)
- `README.md` - Documentación completa

### Scripts de Compilación
- `compilar.bat` - Script básico de compilación
- `compilar_mejorado.bat` - Script avanzado con verificaciones

### Scripts de Prueba  
- `test_dependencies.py` - Verifica dependencias instaladas
- `test_subnets.py` - Prueba detección de subredes
- `test_scan.py` - Prueba básica de escaneo
- `mostrar_puertos.py` - Visualiza configuración completa de puertos
- `verificar_puertos.py` - Verifica puertos específicos incluidos

## 🚀 Uso Rápido

### Opción 1: Ejecutar directamente
```bash
# Instalar dependencia
pip install aiohttp

# Ejecutar escáner
python web-locals.py
```

### Opción 2: Compilar como binario
```bash
# Ejecutar compilación automática
compilar_mejorado.bat

# El ejecutable se generará en dist\WebLocalsScanner.exe
```

## 🎯 Características Clave

✅ **Sin dependencias complicadas** - Solo aiohttp, sin netifaces  
✅ **Detección automática de redes** - Usa herramientas del sistema  
✅ **Escaneo asíncrono rápido** - 50 conexiones simultáneas  
✅ **Puertos extensivos** - 345 puertos únicos incluidos  
✅ **Desarrollos propios cubiertos** - Puertos "raros" como 5555, 6666, 8447, 8449  
✅ **3 modos de escaneo** - Rápido (8), Normal (58), Exhaustivo (345)  
✅ **Resultados en tiempo real** - Ve los hallazgos mientras escanea  
✅ **Reporte detallado** - Archivo de texto con timestamp  
✅ **Compilación PyInstaller** - Binario autónomo para Windows  
✅ **Compatible con políticas corporativas** - Sin Python requerido en destino  

## 📊 Puertos Escaneados

### 🚀 Modo Rápido (8 puertos)
80, 443, 8080, 8443, 8000, 9000, 3000, 5000

### ⚡ Modo Normal (58 puertos)
Comunes + Extendidos para equilibrio perfecto

### 🔍 Modo Exhaustivo (345 puertos únicos)
**INCLUYE TODOS LOS PUERTOS "RAROS" DE DESARROLLOS PROPIOS:**

- **✅ Puertos específicos mencionados**: 5555, 6666, 8447, 8449
- **Patrones repetitivos**: 1111, 2222, 3333, 4444, 7777, 8888, 9999
- **Secuencias numéricas**: 1234, 2345, 3456, 4567, 5678, 6789
- **Puertos 'leet'**: 1337, 1338, 1339, 1340
- **Rangos de desarrollo**: 3001-3009, 4001-4009, 5001-5009, 8001-8059
- **Aplicaciones empresariales**: 8200-8905 (por grupos)
- **Testing y staging**: 9100-9905 (por grupos)
- **Puertos altos**: 10001-12009 (por grupos)

## 🔧 Configuración Técnica

```python
# Timeouts optimizados
CONNECT_TIMEOUT = 2s
READ_TIMEOUT = 3s  
TOTAL_TIMEOUT = 5s

# Concurrencia
MAX_CONCURRENT = 50 conexiones

# Modos de escaneo
RÁPIDO = 8 puertos (~30s por /24)
NORMAL = 58 puertos (~8min por /24)  
EXHAUSTIVO = 345 puertos (~2.5h por /24)

# Detección de redes
- Socket para IP local
- ipconfig en Windows
- Subredes comunes como fallback
```

## 💡 Casos de Uso

- **Auditorías de seguridad** - Encuentra servicios expuestos internamente
- **Inventario de aplicaciones** - Mapea servicios web en la red corporativa  
- **Desarrollo/Testing** - Descubre entornos de desarrollo activos
- **Troubleshooting** - Identifica servicios en puertos no estándar
- **Compliance** - Verifica servicios no autorizados

## 🛡️ Ventajas de Seguridad

- **Sin dependencias C++** - No requiere compiladores en sistemas restringidos
- **Binario autónomo** - Se ejecuta sin Python instalado
- **Minimal footprint** - Solo 1 dependencia externa
- **Portable** - Funciona en cualquier Windows sin configuración

## 📝 Ejemplo de Salida

```
🌐 Escaneando subred 192.168.1.0/24...
✅ 🌐 http://192.168.1.1:80 → Router Login [200]
    🔧 Server: nginx/1.18.0
✅ 🔒 https://192.168.1.100:443 → Internal Portal [200]  
    🔧 Server: Apache/2.4.41
⚠️ 🌐 http://192.168.1.50:8080 → Development Server [404]
```

## 🎉 Listo para Usar

El proyecto está completamente funcional y listo para:
1. **Ejecución directa** con Python 3.7+
2. **Compilación** como binario Windows
3. **Distribución** en entornos corporativos restringidos

¡Perfecto para auditorías de red y descubrimiento de servicios internos!