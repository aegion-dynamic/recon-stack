"""
Logging configuration for the reconnaissance pipeline.
"""
import logging
import os
from datetime import datetime
from pathlib import Path


def setup_logging(log_level=logging.INFO, log_file=None):
    """
    Setup comprehensive logging configuration for the reconnaissance pipeline.
    
    Args:
        log_level: Logging level (default: INFO)
        log_file: Custom log file path (default: auto-generated with timestamp)
    
    Returns:
        logger: Configured logger instance
    """
    # Create logs directory if it doesn't exist
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)
    
    # Generate log filename with timestamp if not provided
    if log_file is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = logs_dir / f"recon_pipeline_{timestamp}.log"
    
    # Create logger
    logger = logging.getLogger("recon_pipeline")
    logger.setLevel(log_level)
    
    # Clear any existing handlers
    logger.handlers.clear()
    
    # Create formatters
    detailed_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
    )
    simple_formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s'
    )
    
    # File handler for detailed logging
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(detailed_formatter)
    
    # Console handler for user-friendly output
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(simple_formatter)
    
    # Add handlers to logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    # Log initial setup
    logger.info(f"Logging initialized. Log file: {log_file}")
    logger.info(f"Log level: {logging.getLevelName(log_level)}")
    
    return logger


def get_module_logger(module_name):
    """
    Get a logger for a specific module.
    
    Args:
        module_name: Name of the module
    
    Returns:
        logger: Module-specific logger
    """
    return logging.getLogger(f"recon_pipeline.{module_name}")
