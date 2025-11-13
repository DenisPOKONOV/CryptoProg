#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/cryptlib.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/osrng.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

// Функция для вывода меню
void printMenu() {
    cout << "=== Программа шифрования/дешифрования ===" << endl;
    cout << "1. Зашифровать файл" << endl;
    cout << "2. Расшифровать файл" << endl;
    cout << "3. Выход" << endl;
    cout << "Выберите режим работы: ";
}

// Функция для получения пароля
string getPassword() {
    string password;
    cout << "Введите пароль: ";
    cin >> password;
    return password;
}

// Функция для генерации ключа и IV из пароля
void generateKeyIV(const string& password, byte* key, byte* iv, size_t keySize, size_t ivSize) {
    // Генерация соли
    byte salt[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    
    // Используем PBKDF2 для генерации ключа из пароля
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, keySize, 0, 
                   reinterpret_cast<const byte*>(password.data()), password.size(),
                   salt, sizeof(salt), 1000);
    
    // Генерируем IV из пароля с помощью хэша и берем только нужное количество байт
    byte hash[SHA256::DIGESTSIZE];
    SHA256().CalculateDigest(hash, reinterpret_cast<const byte*>(password.data()), password.size());
    
    // Копируем только необходимое количество байт для IV
    memcpy(iv, hash, ivSize);
}

// Функция для сохранения IV в файл (для демонстрации)
void saveIVToFile(const byte* iv, size_t ivSize, const string& filename) {
    ofstream file(filename + ".iv", ios::binary);
    if (file) {
        file.write(reinterpret_cast<const char*>(iv), ivSize);
    }
}

// Функция для загрузки IV из файла
void loadIVFromFile(byte* iv, size_t ivSize, const string& filename) {
    ifstream file(filename + ".iv", ios::binary);
    if (file) {
        file.read(reinterpret_cast<char*>(iv), ivSize);
    } else {
        // Если файл не найден, генерируем IV по умолчанию
        memset(iv, 0, ivSize);
    }
}

// Функция шифрования
void encryptFile(const string& inputFile, const string& outputFile, const string& password) {
    try {
        // Размеры ключа и IV для AES
        const size_t KEY_SIZE = AES::DEFAULT_KEYLENGTH;
        const size_t IV_SIZE = AES::BLOCKSIZE;
        
        byte key[KEY_SIZE], iv[IV_SIZE];
        
        // Генерация ключа и IV из пароля
        generateKeyIV(password, key, iv, KEY_SIZE, IV_SIZE);
        
        // Сохраняем IV в отдельный файл (в реальном приложении IV должен сохраняться с зашифрованными данными)
        saveIVToFile(iv, IV_SIZE, outputFile);
        
        // Шифрование в режиме CBC
        CBC_Mode<AES>::Encryption encryption;
        encryption.SetKeyWithIV(key, KEY_SIZE, iv, IV_SIZE);
        
        // Чтение исходного файла и запись зашифрованного
        FileSource fileSource(inputFile.c_str(), true,
                     new StreamTransformationFilter(encryption,
                         new FileSink(outputFile.c_str())
                     )
                    );
        
        cout << "Файл успешно зашифрован: " << outputFile << endl;
        cout << "IV сохранен в: " << outputFile << ".iv" << endl;
        
    } catch (const Exception& e) {
        cerr << "Ошибка при шифровании: " << e.what() << endl;
        throw;
    }
}

// Функция дешифрования
void decryptFile(const string& inputFile, const string& outputFile, const string& password) {
    try {
        // Размеры ключа и IV для AES
        const size_t KEY_SIZE = AES::DEFAULT_KEYLENGTH;
        const size_t IV_SIZE = AES::BLOCKSIZE;
        
        byte key[KEY_SIZE], iv[IV_SIZE];
        
        // Генерация ключа из пароля
        byte salt[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
        pbkdf.DeriveKey(key, KEY_SIZE, 0, 
                       reinterpret_cast<const byte*>(password.data()), password.size(),
                       salt, sizeof(salt), 1000);
        
        // Загружаем IV из файла
        loadIVFromFile(iv, IV_SIZE, inputFile);
        
        // Дешифрование в режиме CBC
        CBC_Mode<AES>::Decryption decryption;
        decryption.SetKeyWithIV(key, KEY_SIZE, iv, IV_SIZE);
        
        // Чтение зашифрованного файла и запись расшифрованного
        FileSource fileSource(inputFile.c_str(), true,
                     new StreamTransformationFilter(decryption,
                         new FileSink(outputFile.c_str())
                     )
                    );
        
        cout << "Файл успешно расшифрован: " << outputFile << endl;
        
    } catch (const Exception& e) {
        cerr << "Ошибка при дешифровании: " << e.what() << endl;
        throw;
    }
}

int main() {
    int choice;
    string inputFile, outputFile, password;
    
    while (true) {
        printMenu();
        cin >> choice;
        cin.ignore(); // Очистка буфера
        
        switch (choice) {
            case 1: {
                cout << "Введите имя исходного файла: ";
                getline(cin, inputFile);
                cout << "Введите имя зашифрованного файла: ";
                getline(cin, outputFile);
                password = getPassword();
                
                try {
                    encryptFile(inputFile, outputFile, password);
                } catch (...) {
                    cerr << "Не удалось зашифровать файл" << endl;
                }
                break;
            }
            case 2: {
                cout << "Введите имя зашифрованного файла: ";
                getline(cin, inputFile);
                cout << "Введите имя расшифрованного файла: ";
                getline(cin, outputFile);
                password = getPassword();
                
                try {
                    decryptFile(inputFile, outputFile, password);
                } catch (...) {
                    cerr << "Не удалось расшифровать файл" << endl;
                }
                break;
            }
            case 3:
                cout << "Выход из программы." << endl;
                return 0;
            default:
                cout << "Неверный выбор. Попробуйте снова." << endl;
        }
        cout << endl;
    }
    
    return 0;
}
