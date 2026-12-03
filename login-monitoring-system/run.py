"""Entry point.  Start the app with:  python run.py"""
from app import create_app

app = create_app()

if __name__ == "__main__":
    # debug=False on purpose: Flask's debug mode exposes an interactive
    # console, which must never be enabled on a security tool.
    app.run(host="127.0.0.1", port=5000, debug=False)
