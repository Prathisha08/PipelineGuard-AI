import requests
import pickle
import os

# Hard-coded AWS key (BAD!)
aws_key = "AKIAIOSFODNN7EXAMPLE"
password = "supersecret123"

def load_user(data):
    return pickle.loads(data)  # dangerous

def get_data():
    result = subprocess.run("ls " + user_input, shell=True)
