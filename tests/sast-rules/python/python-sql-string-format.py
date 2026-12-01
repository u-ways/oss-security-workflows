def find(cursor, name, user_id):
    # ruleid: python-sql-string-format
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(name))
    # ruleid: python-sql-string-format
    cursor.execute("DELETE FROM users WHERE id = " + user_id)
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
