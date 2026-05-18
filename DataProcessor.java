import java.io.*;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class DataProcessor extends HttpServlet {
    
    // Category: Deserialization (Arbitrary type instantiation)
    // Severity: High (Unauthenticated RCE potential via raw stream processing)
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            // Untrusted bytes straight from the request body stream
            InputStream rawStream = request.getInputStream();
            ObjectInputStream objectStream = new ObjectInputStream(rawStream);
            
            // Claude Security highlights this exact line as a major risk:
            // It reads objects without specifying look-ahead validation or class safe-lists
            Object untrustedObject = objectStream.readObject(); 
            objectStream.close();
            
            response.getWriter().println("Payload parsed successfully.");
        } catch (Exception exception) {
            response.getWriter().println("Processing exception: " + exception.getMessage());
        }
    }
}
