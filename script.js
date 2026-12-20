function checkURL() {
    let url = document.getElementById("urlInput").value;
    let result = document.getElementById("result");

    if (url === "") {
        result.innerHTML = "Please enter a URL";
        return;
    }

    if (url.startsWith("https://")) {
        result.innerHTML = "URL entered. Further security check required.";
    } else {
        result.innerHTML = "Warning: This URL needs careful checking.";
    }
}
