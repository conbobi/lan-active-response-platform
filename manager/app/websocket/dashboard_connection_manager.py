import logging
from fastapi import WebSocket

logger = logging.getLogger(__name__)


class DashboardConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def send_local(self, message: dict):
        """Gửi cho các trình duyệt đang nối vào tiến trình NÀY."""
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.warning(f"Failed to send message to dashboard websocket client: {e}")
                self.disconnect(connection)

    async def broadcast(self, message: dict):
        await self.send_local(message)
        # Nhiều Manager (LARP_CLUSTER_EVENTS): báo MÃ của tin cho Manager khác để trình duyệt nối ở đó cũng làm mới.
        from app.services.core import cluster_events
        cluster_events.dashboard(message)      # không làm gì khi cờ tắt


dashboard_manager = DashboardConnectionManager()
