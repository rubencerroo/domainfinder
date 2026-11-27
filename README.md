# Domain Finder

Comprueba si un nombre está libre en **todas las extensiones de dominio que existen** (unas 1.400) con un solo comando.

```bash
python domainfinder.py minombre
python domainfinder.py minombre --workers 80 --timeout 10
python domainfinder.py minombre --dns-only   # rápido, menos fiable
```

## Cómo decide si un dominio está libre

Usa tres métodos en cascada, del más fiable al menos fiable:

1. **RDAP**: la API REST oficial de los registros, usando el *bootstrap* de IANA para saber a qué servidor preguntar en cada extensión.
2. **WHOIS**: si la extensión no tiene RDAP, consulta directamente su servidor WHOIS por el puerto 43.
3. **DNS**: como último recurso. Un dominio sin DNS no siempre está libre, así que el resultado se marca como "probablemente disponible".

## Detalles

- Consultas en paralelo con un **límite por servidor** para no saturar ni recibir bloqueos de los registros.
- Caché local de 7 días con la lista de extensiones y los servidores RDAP y WHOIS.
- Solo usa la librería estándar de Python: no hace falta instalar nada.

## Licencia

[MIT](LICENSE)
