"""
Centralized logging for AEGIS-Ω.
Tries Loguru first, falls back to standard logging.
"""

import sys
from pathlib import Path

try:
    from aegis_omega.utils.logger import logger

    def setup_logger(log_level: str = "INFO", log_dir: str = "logs") -> None:
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        logger.remove()
        logger.add(
            sys.stdout,
            level=log_level,
            format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
            colorize=True,
        )
        logger.add(
            f"{log_dir}/aegis_omega_{{time:YYYY-MM-DD}}.log",
            level=log_level,
            format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
            rotation="00:00",
            retention="30 days",
            compression="zip",
            enqueue=True,
        )
        logger.info("AEGIS-Ω Logger initialized (loguru)")

except ImportError:
    import logging

    logger = logging.getLogger("aegis_omega")

    def setup_logger(log_level: str = "INFO", log_dir: str = "logs") -> None:
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            level=getattr(logging, log_level.upper(), logging.INFO),
            format="%(asctime)s | %(levelname)-8s | %(name)s:%(funcName)s:%(lineno)d - %(message)s",
            handlers=[
                logging.StreamHandler(sys.stdout),
                logging.FileHandler(f"{log_dir}/aegis_omega.log"),
            ],
        )
        logging.Logger.success = logging.Logger.info  # type: ignore
        logger.info("AEGIS-Ω Logger initialized (stdlib fallback)")
