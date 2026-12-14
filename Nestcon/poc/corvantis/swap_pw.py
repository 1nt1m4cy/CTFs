import sqlite3
db = sqlite3.connect('/var/lib/gitea/data/gitea.db')
h = '$2b$10$JaEZ04TsI0yzuE1lS6o1fOXlpCjBFudLjPpf72JcxecccZD0LwcsK'
db.execute("UPDATE user SET passwd_hash_algo='bcrypt$10', salt='9f2cd0f90dc669bd2d260f19e11b1798', passwd=? WHERE lower_name='marcus'", (h,))
db.commit()
print('updated')
