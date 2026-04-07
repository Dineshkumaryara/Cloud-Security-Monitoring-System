from pymongo import MongoClient

MONGO_URI = "mongodb+srv://cloud_security:cloud_security@cluster0.l30zegx.mongodb.net/?appName=Cluster0"
client = MongoClient(MONGO_URI)
db = client["cloud_security_db"]

logs_collection = db["logs"]
alerts_collection = db["alerts"]
