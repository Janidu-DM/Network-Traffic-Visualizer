from PyQt5 import QtWidgets
import sys

from ui_FrontendUI import Ui_MainWindow
from controller import MainWindow
from mock_data import generate_packet
from traffic_controller import MockTrafficController

if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)

    MainWindow = QtWidgets.QMainWindow()
    ui = Ui_MainWindow()
    ui.setupUi(MainWindow)

    MainWindow.show()

    sys.exit(app.exec_())



