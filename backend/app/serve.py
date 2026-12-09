"""Start the whole site:  python -m app.serve   (run from the backend folder).

The address and port come from .env (BIND_ADDRESS, WEB_PORT). The default is
http://127.0.0.1:8080, which only this computer can open.
"""
import uvicorn

from .config import get_settings


def main() -> None:
    settings = get_settings()
    print(f"Incident Grade Predictor: http://{settings.bind_address}:{settings.web_port}  (Ctrl+C stops it)")
    uvicorn.run("app.main:app", host=settings.bind_address, port=settings.web_port,
                server_header=False, proxy_headers=False, log_level="info")


if __name__ == "__main__":
    main()
