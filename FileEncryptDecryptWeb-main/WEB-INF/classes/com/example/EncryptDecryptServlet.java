package com.example;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

// Correct Jakarta imports for Tomcat 10+
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;

@WebServlet("/EncryptDecryptServlet")
@MultipartConfig
public class EncryptDecryptServlet extends HttpServlet {

    private static final String KEY_FILE = "C:/apache-tomcat-10.1.49/webapps/FileEncryptDecryptWeb/encryption_key.key"; // Key stored in C drive

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        String action = request.getParameter("action");
        Part filePart = request.getPart("file");

        // Save uploaded file temporarily
        File uploadedFile = File.createTempFile("upload_", ".tmp");
        try (InputStream fileContent = filePart.getInputStream();
             FileOutputStream fos = new FileOutputStream(uploadedFile)) {
            fileContent.transferTo(fos);
        }

        try {
            SecretKey key;
            File keyFile = new File(KEY_FILE);

            if (keyFile.exists()) {
                key = loadKey();
            } else {
                key = generateKey();
                saveKey(key);
            }

            File outputFile = File.createTempFile(action + "_", ".tmp");

            if ("encrypt".equalsIgnoreCase(action)) {
                processFile(Cipher.ENCRYPT_MODE, key, uploadedFile, outputFile);
            } else if ("decrypt".equalsIgnoreCase(action)) {
                try {
                    processFile(Cipher.DECRYPT_MODE, key, uploadedFile, outputFile);
                } catch (Exception e) {
                    showError(response, "Decryption failed. Possibly wrong key or invalid encrypted file.");
                    return;
                }
            } else {
                showError(response, "Invalid action specified.");
                return;
            }

            // Return processed file to user
            response.setContentType("application/octet-stream");
            response.setHeader("Content-Disposition", "attachment; filename=" + action + "_output.dat");

            try (FileInputStream fis = new FileInputStream(outputFile);
                 OutputStream os = response.getOutputStream()) {
                fis.transferTo(os);
            }

            uploadedFile.delete();
            outputFile.delete();

        } catch (Exception e) {
            showError(response, "Error: " + e.getMessage());
        }
    }

    private void showError(HttpServletResponse response, String message) throws IOException {
        response.setContentType("text/html");
        response.getWriter().println("<h3 style='color:red; text-align:center;'>" + message + "</h3>");
    }

    private static SecretKey generateKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(128);
        return keyGen.generateKey();
    }

    private static void saveKey(SecretKey key) throws IOException {
        String encodedKey = Base64.getEncoder().encodeToString(key.getEncoded());
        try (FileWriter fw = new FileWriter(KEY_FILE)) {
            fw.write(encodedKey);
        }
        System.out.println("Key saved to: " + KEY_FILE);
    }

    private static SecretKey loadKey() throws IOException {
        String encodedKey = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(KEY_FILE)));
        byte[] decodedKey = Base64.getDecoder().decode(encodedKey);
        return new SecretKeySpec(decodedKey, 0, decodedKey.length, "AES");
    }

    private static void processFile(int mode, SecretKey key, File inputFile, File outputFile) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(mode, key);

        try (FileInputStream fis = new FileInputStream(inputFile);
             FileOutputStream fos = new FileOutputStream(outputFile)) {
            byte[] inputBytes = fis.readAllBytes();
            byte[] outputBytes = cipher.doFinal(inputBytes);
            fos.write(outputBytes);
        }
    }
}
