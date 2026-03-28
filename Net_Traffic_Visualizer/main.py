import sys
import os
from PyQt5 import QtWidgets
from controller import NetworkController
import style_Manager

if __name__ == "__main__":

    app = QtWidgets.QApplication(sys.argv)

    #Apply Theme
    style_Manager.apply_theme(app)

    #Load Controller
    window = NetworkController()

    #Apply Custom Styles to buttons and tables
    window.show()

    sys.exit(app.exec_())