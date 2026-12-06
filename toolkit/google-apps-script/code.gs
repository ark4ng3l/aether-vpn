// Aether VPN - Google Apps Script Relay Proxy
// Deploy at script.google.com -> Deploy -> New deployment -> Web app -> Access: Anyone

function doGet(e) {
  return handleRequest(e);
}

function doPost(e) {
  return handleRequest(e);
}

function handleRequest(e) {
  var targetUrl = e && e.parameter ? e.parameter.url : '';
  if (!targetUrl) {
    return ContentService.createTextOutput('Aether Google Apps Script Proxy Ready. Usage: ?url=https://example.com');
  }

  try {
    var response = UrlFetchApp.fetch(targetUrl, {
      muteHttpExceptions: true,
      followRedirects: true
    });
    var output = response.getContentText();
    var headers = response.getHeaders();
    var contentType = headers['Content-Type'] || headers['content-type'] || 'text/plain';

    return ContentService.createTextOutput(output).setMimeType(
      contentType.indexOf('json') > -1 ? ContentService.MimeType.JSON : ContentService.MimeType.TEXT
    );
  } catch (err) {
    return ContentService.createTextOutput('Error: ' + err.toString());
  }
}
