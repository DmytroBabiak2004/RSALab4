using Microsoft.Win32;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Diagnostics;
using RSALAb4;

namespace RSALab4
{
    public partial class MainWindow : Window
    {
        private string inputPath = string.Empty;
        private string outputPath = string.Empty;
        private RSACryptoServiceProvider rsaProvider;
        private byte[] rsaPublicKeyXml;
        private byte[] rsaPrivateKeyXml;

        public MainWindow()
        {
            InitializeComponent();
            Log("Готово до роботи.");
        }

        private void Window_MouseLeftButtonDown(object sender, MouseButtonEventArgs e) => DragMove();

        private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

        private void BrowseInput_Click(object sender, RoutedEventArgs e)
        {
            var ofd = new OpenFileDialog();
            if (ofd.ShowDialog() == true)
            {
                inputPath = ofd.FileName;
                InputFileTextBox.Text = inputPath;
                Log($"Вибрано вхідний файл: {inputPath}");
            }
        }

        private void BrowseOutput_Click(object sender, RoutedEventArgs e)
        {
            var sfd = new SaveFileDialog();
            if (sfd.ShowDialog() == true)
            {
                outputPath = sfd.FileName;
                OutputFileTextBox.Text = outputPath;
                Log($"Вибрано вихідний файл: {outputPath}");
            }
        }

        private void Log(string text)
        {
            LogTextBox.Text += DateTime.Now.ToString("HH:mm:ss") + " - " + text + "\n";
            LogTextBox.ScrollToEnd();
        }

        private void GenerateRSA_Click(object sender, RoutedEventArgs e)
        {

            rsaProvider?.Dispose();
            rsaProvider = new RSACryptoServiceProvider(2048);
            var pub = rsaProvider.ToXmlString(false);
            var priv = rsaProvider.ToXmlString(true);
            rsaPublicKeyXml = Encoding.UTF8.GetBytes(pub);
            rsaPrivateKeyXml = Encoding.UTF8.GetBytes(priv);
            Log("Згенеровано RSA ключі (2048 біт). Ключ збережено в пам'яті.");
            RSAStatus.Text = "Ключі згенеровано (2048 біт).";
        }

        private async void EncryptRSA_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(inputPath) || string.IsNullOrEmpty(outputPath))
            {
                MessageBox.Show("Оберіть вхідний та вихідний файли.");
                return;
            }
            if (rsaProvider == null)
            {
                MessageBox.Show("Згенеруйте RSA ключі перед шифруванням.");
                return;
            }

            try
            {

                var plain = File.ReadAllBytes(inputPath);

                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.GenerateKey();
                    aes.GenerateIV();

                    var encryptedKey = rsaProvider.Encrypt(aes.Key, true); 

                    var sw = Stopwatch.StartNew();

                    byte[] cipher;
                    using (var ms = new MemoryStream())
                    using (var crypto = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        crypto.Write(plain, 0, plain.Length);
                        crypto.FlushFinalBlock();
                        cipher = ms.ToArray();
                    }

                    sw.Stop();
                    var aesTimeMs = sw.Elapsed.TotalMilliseconds;

                    using (var outFs = new FileStream(outputPath, FileMode.Create, FileAccess.Write))
                    using (var bw = new BinaryWriter(outFs))
                    {
                        bw.Write(encryptedKey.Length);
                        bw.Write(encryptedKey);
                        bw.Write(aes.IV.Length);
                        bw.Write(aes.IV);
                        bw.Write(cipher.Length);
                        bw.Write(cipher);
                    }

                    RSAStatus.Text = $"AES шифрування часу: {aesTimeMs:F2} ms; RSA (ключ) довжина = {encryptedKey.Length} bytes";
                    Log($"RSA (гібрид) — AES шифрування: {aesTimeMs:F2} ms. Файл збережено: {outputPath}");
                }
            }
            catch (Exception ex)
            {
                Log("Помилка RSA шифрування: " + ex.Message);
            }
        }

        private void DecryptRSA_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(inputPath) || string.IsNullOrEmpty(outputPath))
            {
                MessageBox.Show("Оберіть вхідний та вихідні файли (вхідний повинен бути RSA-зашифрований).");
                return;
            }
            if (rsaProvider == null)
            {
                MessageBox.Show("Потрібен RSA приватний ключ у пам'яті (згенеруйте ключі).");
                return;
            }

            try
            {
                byte[] encryptedKey;
                byte[] iv;
                byte[] cipher;
                using (var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read))
                using (var br = new BinaryReader(inFs))
                {
                    var lenKey = br.ReadInt32();
                    encryptedKey = br.ReadBytes(lenKey);
                    var ivLen = br.ReadInt32();
                    iv = br.ReadBytes(ivLen);
                    var cipherLen = br.ReadInt32();
                    cipher = br.ReadBytes(cipherLen);
                }

                var sw = Stopwatch.StartNew();
                var aesKey = rsaProvider.Decrypt(encryptedKey, true); // OAEP

                byte[] plain;
                using (var aes = Aes.Create())
                {
                    aes.Key = aesKey;
                    aes.IV = iv;
                    using (var ms = new MemoryStream())
                    using (var crypto = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                    {
                        crypto.Write(cipher, 0, cipher.Length);
                        crypto.FlushFinalBlock();
                        plain = ms.ToArray();
                    }
                }
                sw.Stop();
                var totalMs = sw.Elapsed.TotalMilliseconds;

                File.WriteAllBytes(outputPath, plain);
                RSAStatus.Text = $"Розшифровано. Час decrypt (RSA decrypt key + AES decrypt): {totalMs:F2} ms";
                Log($"RSA розшифрування: {totalMs:F2} ms. Файл збережено: {outputPath}");
            }
            catch (Exception ex)
            {
                Log("Помилка RSA розшифрування: " + ex.Message);
            }
        }

        private async void EncryptRC5_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(inputPath) || string.IsNullOrEmpty(outputPath))
            {
                MessageBox.Show("Оберіть вхідний та вихідний файли.");
                return;
            }

            try
            {
                var plain = File.ReadAllBytes(inputPath);
                // В RC5 реалізація нижче: RC5_32/12/16 CBC з PKCS7
                var key = new byte[16]; // 128-bit key
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(key);
                var iv = new byte[8]; // RC5 block = 64-bit for w=32? Actually RC5-32 has 64-bit block. Use 8-byte IV
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(iv);

                var sw = Stopwatch.StartNew();
                var cipher = RC5Util.EncryptCBC(plain, key, iv);
                sw.Stop();
                var encMs = sw.Elapsed.TotalMilliseconds;

                // Формат: [keyLength(4)][key][ivLength(4)][iv][cipher]
                using (var outFs = new FileStream(outputPath, FileMode.Create, FileAccess.Write))
                using (var bw = new BinaryWriter(outFs))
                {
                    bw.Write(key.Length);
                    bw.Write(key);
                    bw.Write(iv.Length);
                    bw.Write(iv);
                    bw.Write(cipher.Length);
                    bw.Write(cipher);
                }

                RC5Status.Text = $"RC5 CBC зашифровано за {encMs:F2} ms (ключ {key.Length} bytes).";
                Log($"RC5 шифрування: {encMs:F2} ms. Файл збережено: {outputPath}");
            }
            catch (Exception ex)
            {
                Log("Помилка RC5 шифрування: " + ex.Message);
            }
        }

        private void DecryptRC5_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(inputPath) || string.IsNullOrEmpty(outputPath))
            {
                MessageBox.Show("Оберіть вхідний та вихідний файли (вхідний повинен бути RC5-зашифрований).");
                return;
            }

            try
            {
                byte[] key; byte[] iv; byte[] cipher;
                using (var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read))
                using (var br = new BinaryReader(inFs))
                {
                    var keyLen = br.ReadInt32();
                    key = br.ReadBytes(keyLen);
                    var ivLen = br.ReadInt32();
                    iv = br.ReadBytes(ivLen);
                    var cipherLen = br.ReadInt32();
                    cipher = br.ReadBytes(cipherLen);
                }

                var sw = Stopwatch.StartNew();
                var plain = RC5Util.DecryptCBC(cipher, key, iv);
                sw.Stop();
                var decMs = sw.Elapsed.TotalMilliseconds;

                File.WriteAllBytes(outputPath, plain);
                RC5Status.Text = $"RC5 розшифровано за {decMs:F2} ms.";
                Log($"RC5 розшифрування: {decMs:F2} ms. Файл збережено: {outputPath}");
            }
            catch (Exception ex)
            {
                Log("Помилка RC5 розшифрування: " + ex.Message);
            }
        }

        private void SaveReport_Click(object sender, RoutedEventArgs e)
        {
            var sfd = new SaveFileDialog { Filter = "Text report|*.txt", FileName = "report.txt" };
            if (sfd.ShowDialog() == true)
            {
                File.WriteAllText(sfd.FileName, LogTextBox.Text, Encoding.UTF8);
                Log("Звіт збережено: " + sfd.FileName);
            }
        }

        private void Clear_Click(object sender, RoutedEventArgs e)
        {
            LogTextBox.Clear();
            RSAStatus.Text = "-";
            RC5Status.Text = "-";
            Log("Очистка виконана.");
        }
    }
}
