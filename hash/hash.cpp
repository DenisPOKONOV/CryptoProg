#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/cryptlib.h>
#include <cryptopp/sha.h>  // Изменили с sha256.h на sha.h
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cerr << "Использование: " << argv[0] << " <имя файла>" << endl;
        return 1;
    }

    string filename = argv[1];
    
    try {
        // Создание хэш-объекта SHA-256
        SHA256 hash;
        string digest;
        
        // Вычисление хэша файла
        FileSource fileSource(filename.c_str(), true, 
                       new HashFilter(hash,
                           new HexEncoder(
                               new StringSink(digest)
                           )
                       )
                      );
        
        cout << "SHA-256 хэш файла '" << filename << "':" << endl;
        cout << digest << endl;
        
    } catch (const Exception& e) {
        cerr << "Ошибка Crypto++: " << e.what() << endl;
        return 1;
    } catch (const exception& e) {
        cerr << "Ошибка: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}
