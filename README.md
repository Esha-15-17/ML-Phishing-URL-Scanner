🛡️ ML-Based Malicious URL / Phishing Scanner

Machine Learning Based Cybersecurity Project

Overview
This project develops a machine learning-based tool for identifying potentially malicious and phishing URLs.
The system uses a Random Forest classifier to analyze URL characteristics and predict whether a URL is potentially phishing or legitimate.

Technologies
- Python
- Machine Learning
- Random Forest
- Scikit-learn
- Pandas
- NumPy
- Streamlit
- Google Colab

Features
- URL feature extraction
- Phishing URL classification
- Legitimate URL classification
- Phishing probability
- Suspicious URL indicators
- Machine learning model evaluation
- Interactive web application

Dataset
PhiUSIIL Phishing URL Dataset – UCI Machine Learning Repository.
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

Project Structure
- app.py – Web application
- ML_Phishing_URL_Scanner.ipynb – Model training and evaluation
- phishing_url_model.pkl – Trained model
- feature_columns.pkl – Model feature columns
- requirements.txt – Required libraries
How to Use
1. Open the live application.
2. Enter a website URL.
3. Click Scan URL.
4. View the ML prediction.
5. Review the phishing probability and suspicious indicators.

Machine Learning Algorithm
Random Forest Classifier.

Disclaimer
This tool provides machine learning-based predictions using URL characteristics. It does not guarantee website safety or replace professional threat intelligence services.

Deployment
Hosted using Streamlit Community Cloud and source code available on GitHub.
