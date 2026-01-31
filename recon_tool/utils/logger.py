import logging
import sys

def setup_logger(name="recon_tool", level=logging.INFO):
    """Sets up a centralized logger with console and file handlers."""
    
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Create formatters
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    
    # Console Handler
    if not logger.handlers:
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(level)
        ch.setFormatter(formatter)
        logger.addHandler(ch)
        
        # File Handler (Optional - could be added if needed)
        # fh = logging.FileHandler('recon.log')
        # fh.setFormatter(formatter)
        # logger.addHandler(fh)
        
    return logger

logger = setup_logger()
