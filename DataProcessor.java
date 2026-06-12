import java.io.*;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class DataProcessor extends HttpServlet {
    
    private static final ObjectInputFilter SAFE_FILTER = ObjectInputFilter.Config.createFilter("com.myapp.SafePayload;!*");
    
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            InputStream rawStream = request.getInputStream();
            ObjectInputStream objectStream = new ObjectInputStream(rawStream);
            objectStream.setObjectInputFilter(SAFE_FILTER);
            
            Object untrustedObject = objectStream.readObject();
            objectStream.close();
            
            response.getWriter().println("Payload parsed successfully.");
        } catch (InvalidClassException ice) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Rejected: disallowed class");
        } catch (Exception exception) {
            response.getWriter().println("Processing exception: " + exception.getMessage());
        }
    }
}
