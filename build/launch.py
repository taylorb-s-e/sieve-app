"""PyInstaller entry point: run Sieve as a package so its relative imports work."""
from app.main import main

if __name__ == "__main__":
    main()
