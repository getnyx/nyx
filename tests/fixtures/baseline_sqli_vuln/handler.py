import os
import sqlite3

def get_user(db):
    user_id = input()
    query = "SELECT * FROM users WHERE id = " + user_id
    return db.execute(query)
