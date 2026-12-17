package samples

import "os"

func SaveArchive(data []byte) error {
    return os.WriteFile("private_records.txt", data, 0666)
}
