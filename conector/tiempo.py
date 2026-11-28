"""Reloj inyectable. En la base todo se guarda en UTC con formato ISO; la hora local solo se usa para mostrar."""

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo


class Reloj:
    """Reloj real. Las pruebas y la demo usan RelojFalso para adelantar el tiempo sin esperar."""

    def ahora(self) -> datetime:
        return datetime.now(timezone.utc)


class RelojFalso(Reloj):
    def __init__(self, inicio: datetime | None = None):
        self.momento = inicio or datetime(2026, 11, 28, 15, 0, tzinfo=timezone.utc)

    def ahora(self) -> datetime:
        return self.momento

    def adelantar(self, segundos: float) -> None:
        self.momento += timedelta(seconds=segundos)


def a_texto(momento: datetime) -> str:
    """Formato único en la base: '2026-11-28T15:00:00.000000+00:00' (ordenable como texto)."""
    return momento.astimezone(timezone.utc).isoformat(timespec="microseconds")


def desde_texto(texto: str) -> datetime:
    """ISO 8601, segundos Unix (Stripe manda 'created' como número) o milisegundos Unix (13 dígitos, JavaScript).
    Sin zona = UTC, nunca la hora de la PC."""
    texto = str(texto).strip()
    if texto.isdigit() and len(texto) <= 12:
        return datetime.fromtimestamp(int(texto), timezone.utc)
    if texto.isdigit() and len(texto) == 13:
        return datetime.fromtimestamp(int(texto) / 1000, timezone.utc)
    fecha = datetime.fromisoformat(texto.replace("Z", "+00:00") if texto.endswith("Z") else texto)
    return fecha if fecha.tzinfo else fecha.replace(tzinfo=timezone.utc)


def local(texto: str | None, zona: str) -> str:
    """'2026-11-28T15:00:00+00:00' -> '28/11/2026 12:00:00' en la zona del cliente (para el panel)."""
    if not texto:
        return ""
    return desde_texto(texto).astimezone(ZoneInfo(zona)).strftime("%d/%m/%Y %H:%M:%S")
