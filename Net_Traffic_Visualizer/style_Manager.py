import os
from PyQt5.QtWidgets import QApplication, QTableWidgetItem
from PyQt5 import QtGui

# --- 1. CONFIGURATION: PROTOCOL COLORS ---
# We define them here so the Controller is clean.
PROTOCOL_COLORS = {
    "TCP":  "#00ff00",  # Lime Green
    "HTTP": "#00ff00",
    "HTTPS":"#00ff00",
    "UDP":  "#00ffff",  # Cyan
    "DNS":  "#ffff00",  # Yellow
    "DHCP": "#ff00ff",  # Magenta
    "ARP":  "#ff9900",  # Orange
    "ICMP": "#ff3333",  # Red
    "SSH":  "#ff9900",
    "Default": "#ffffff" # White
}

def apply_theme(app: QApplication):
    """
    Applies the base Matrix/Cyber theme using QSS (Qt Style Sheets).
    This replaces all the manual setFont/setStyleSheet calls in the UI file.
    """
    os.environ['QT_API'] = 'pyqt5'
    
    # THE MASTER STYLESHEET
    # This controls the look of the ENTIRE application.
    # THE MASTER STYLESHEET
    cyber_theme = """
    /* --- GLOBAL SETTINGS --- */
    QWidget {
        background-color: #0d0d0d;
        color: #e0e0e0;
        font-family: 'Consolas', 'Monospace', sans-serif;
        font-size: 10pt;
    }

    /* --- BASE BUTTON STYLE --- */
    QPushButton {
        background-color: #1a1a1a;
        border: 1px solid #444;
        border-radius: 4px;
        padding: 6px;
        min-height: 25px;
        font-weight: bold;
        color: #e0e0e0;
    }
    
    /* PRESSED STATE (Generic) - Looks "Clicked" */
    QPushButton:pressed {
        background-color: #000;
        border: 1px inset #555;
    }

    /* --- START BUTTON (GREEN) --- */
    QPushButton#pushButton_Start {
        background-color: #004d00; /* Dark Green Base */
        color: #00ff00;            /* Neon Text */
        border: 1px solid #00aa00;
    }
    QPushButton#pushButton_Start:hover {
        background-color: #006600; /* Brighter Green Hover */
        border: 1px solid #00ff00; /* Neon Border Glow */
        color: white;
    }
    QPushButton#pushButton_Start:pressed {
        background-color: #003300; /* Very Dark Green (Active) */
        border: 1px inset #00ff00;
    }

    /* --- STOP BUTTON (RED) --- */
    QPushButton#pushButton_Stop {
        background-color: #4d0000; /* Dark Red Base */
        color: #ff3333;            /* Neon Red Text */
        border: 1px solid #aa0000;
    }
    QPushButton#pushButton_Stop:hover {
        background-color: #800000; /* Brighter Red Hover */
        border: 1px solid #ff0000; /* Red Border Glow */
        color: white;
    }
    QPushButton#pushButton_Stop:pressed {
        background-color: #330000; /* Very Dark Red (Active) */
        border: 1px inset #ff0000;
    }

    /* --- CLEAR BUTTON (ORANGE) --- */
    QPushButton#pushButton_Clear {
        background-color: #4d2600; /* Dark Orange Base */
        color: #ff9900;            /* Neon Orange Text */
        border: 1px solid #aa5500;
    }
    QPushButton#pushButton_Clear:hover {
        background-color: #804000; /* Brighter Orange Hover */
        border: 1px solid #ffaa00; /* Orange Border Glow */
        color: white;
    }
    QPushButton#pushButton_Clear:pressed {
        background-color: #331a00; /* Very Dark Orange (Active) */
        border: 1px inset #ff9900;
    }

    /* --- TABLE & SCROLLBARS (Keep your existing styles) --- */
    QTableWidget {
        gridline-color: #333;
        background-color: #050505;
        selection-background-color: #004400; /* Dark Green Selection */
        selection-color: white;
    }
    QHeaderView::section {
        background-color: #111;
        color: #00bcd4; /* Cyan Headers */
        padding: 4px;
        border: 1px solid #333;
    }
    QScrollBar:vertical {
        background: #0d0d0d;
        width: 12px;
    }
    QScrollBar::handle:vertical {
        background: #333;
        border-radius: 6px;
        min-height: 20px;
    }
    QScrollBar::handle:vertical:hover {
        background: #00bcd4; /* Cyan Scroll Handle */
    }
    
    /* --- LABELS & CHECKBOXES --- */
    QLabel { color: #00bcd4; font-weight: bold; }
    QCheckBox { color: #ccc; spacing: 5px; }
    QCheckBox::indicator {
        width: 16px; height: 16px; border: 1px solid #555;
    }
    QCheckBox::indicator:checked {
        background-color: #00bcd4; border: 1px solid #00bcd4;
    }
    """
    app.setStyleSheet(cyber_theme)


def colorize_row(table_widget, row_index, protocol_name):
    """
    Helper function to color a specific row based on the protocol.
    Called by Controller.
    """
    hex_color = PROTOCOL_COLORS.get(protocol_name, PROTOCOL_COLORS["Default"])
    color = QtGui.QColor(hex_color)
    
    for col in range(table_widget.columnCount()):
        item = table_widget.item(row_index, col)
        if item:
            item.setForeground(QtGui.QBrush(color))