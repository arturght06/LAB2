import nfstream
from nfstream import NFStreamer
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.tree import DecisionTreeClassifier, plot_tree
from sklearn.metrics import accuracy_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np


mal_pcap_1 = "pcaps/mal/2013-08-20_capture-win2.pcap"
mal_pcap_2 = "pcaps/mal/2013-10-18_capture-win15.pcap"


mal_streamer = NFStreamer(source=mal_pcap_1)
mal_flows = mal_streamer.to_pandas()

print(mal_flows.head(3))
