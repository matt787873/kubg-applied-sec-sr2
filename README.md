# СР2. Управління ключами шифрування AES

Python 3.10+. Підготовка й перевірка:

    python -m pip install -r requirements.txt
    python -m unittest -v

Для демо обрано AES-GCM: конфіденційність і тег автентичності за одну операцію. ECB розкриває повтори; CBC потребує доповнення та MAC; CFB й OFB не перевіряють цілісність. CBC+HMAC додано для порівняння. Сховище зашифроване AES-GCM під KEK, виведеним PBKDF2-SHA256 із випадковою сіллю. Ротація зберігає старі ключі для читання, але нові файли шифрує тільки поточним ключем. Паролі не передаються через аргументи.

    python lab_aes.py rotate
    python lab_aes.py seal sample.txt sample.aes
    python lab_aes.py open sample.aes restored.txt
    cmp sample.txt restored.txt
    python bench_aes.py

Тести охоплюють неправильний пароль, пошкоджений тег, неправильну версію, ротацію та читання контейнера після ротації. Вимірювання: aes-results.json. Прототип читає файли до 32 MiB у пам'ять, без паралельного керування сховищем.
