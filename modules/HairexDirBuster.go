package main

import (
	"bufio"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

var authors = "BengaminButton, Xillen Killers"

func banner() {
	fmt.Println("\033[35mHairexDirBuster\033[0m by " + authors)
}

type Result struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
}

func readWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var words []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		words = append(words, s.Text())
	}
	return words, s.Err()
}
func exportJSON(results []Result, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}
func exportCSV(results []Result, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	w.Write([]string{"path", "status"})
	for _, r := range results {
		w.Write([]string{r.Path, fmt.Sprint(r.Status)})
	}
	return nil
}
func worker(base string, paths <-chan string, results chan<- Result, wg *sync.WaitGroup, client *http.Client) {
	defer wg.Done()
	for p := range paths {
		u := base + p
		r, err := client.Get(u)
		if err == nil {
			results <- Result{Path: p, Status: r.StatusCode}
			r.Body.Close()
		}
	}
}
func main() {
	banner()
	var (
		url      = flag.String("url", "", "Base URL (например, https://site.com/)")
		wordlist = flag.String("w", "wordlist.txt", "Путь к словарю")
		threads  = flag.Int("t", 50, "Потоков")
		export   = flag.String("export", "", "Экспорт (json/csv)")
	)
	flag.Parse()
	if *url == "" {
		fmt.Println("Не указан url")
		os.Exit(1)
	}
	words, err := readWordlist(*wordlist)
	if err != nil {
		fmt.Println("Ошибка чтения словаря:", err)
		os.Exit(1)
	}
	paths := make(chan string, *threads)
	results := make(chan Result, len(words))
	var wg sync.WaitGroup
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	for i := 0; i < *threads; i++ {
		wg.Add(1)
		go worker(*url, paths, results, &wg, client)
	}
	for _, w := range words {
		if !strings.HasPrefix(w, "/") {
			w = "/" + w
		}
		paths <- w
	}
	close(paths)
	wg.Wait()
	close(results)
	var res []Result
	for r := range results {
		if r.Status == 200 || r.Status == 403 || r.Status == 401 {
			fmt.Printf("\033[32m[+] %s [%d]\033[0m\n", r.Path, r.Status)
		} else {
			fmt.Printf("\033[31m[-] %s [%d]\033[0m\n", r.Path, r.Status)
		}
		res = append(res, r)
	}
	if *export != "" {
		if strings.HasSuffix(*export, ".json") {
			err = exportJSON(res, *export)
		} else if strings.HasSuffix(*export, ".csv") {
			err = exportCSV(res, *export)
		} else {
			fmt.Println("Неизвестный формат экспорта")
		}
		if err == nil {
			fmt.Println("Экспортировано в", *export)
		} else {
			fmt.Println("Ошибка экспорта:", err)
		}
	}
}
