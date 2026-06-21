/*!
 * serve-static
 * Copyright(c) 2010 Sencha Inc.
 * Copyright(c) 2011 TJ Holowaychuk
 * Copyright(c) 2014-2016 Douglas Christopher Wilson
 * MIT Licensed
 */

'use strict'

/**
 * Module dependencies.
 * @private
 */

var encodeUrl = require('encodeurl')
var escapeHtml = require('escape-html')
var parseUrl = require('parseurl')
var resolve = require('path').resolve
var send = require('send')
var url = require('url')

/**
 * Module exports.
 * @public
 */

module.exports = serveStatic

/**
 * 静态文件服务
 * @param {string} root - 静态文件目录路径
 * @param {object} [options] - 静态文件服务选项
 * @return {function} - 静态文件服务中间件
 * @public
 */

function serveStatic (root, options) {
  if (!root) {
    throw new TypeError('root path required')
  }

  if (typeof root !== 'string') {
    throw new TypeError('root path must be a string')
  }

  // copy options object
  var opts = Object.create(options || null)

  // fall-though
  // 表示请求是否可以"穿透"当前中间件，传递给下一个中间件
  var fallthrough = opts.fallthrough !== false // 默认 true

  // default redirect
  // 当请求路径是目录时，是否自动重定向到带尾斜杠的 URL
  var redirect = opts.redirect !== false

  // headers listener
  var setHeaders = opts.setHeaders

  // 自定义响应头设置函数，类型必须为 function
  if (setHeaders && typeof setHeaders !== 'function') {
    throw new TypeError('option setHeaders must be function')
  }

  // setup options for send，缓存最大存活时间（秒）
  opts.maxage = opts.maxage || opts.maxAge || 0
  opts.root = resolve(root) // 绝对路径

   // construct directory listener
  var onDirectory = redirect
    ? createRedirectDirectoryListener()
    : createNotFoundDirectoryListener()

  return function serveStatic (req, res, next) {
    // 不是 get 也不是 head 请求
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (fallthrough) {
        return next() // 控制权交给下一个中间件
      }

      // 其他方法不允许访问
      // method not allowed
      res.statusCode = 405
      res.setHeader('Allow', 'GET, HEAD')
      res.setHeader('Content-Length', '0')
      res.end()
      return
    }
    // 因此，这里只处理 get 和 head 请求
    // 其他方法不允许访问

    var forwardError = !fallthrough
    var originalUrl = parseUrl.original(req)
    var path = parseUrl(req).pathname

    // make sure redirect occurs at mount
    if (path === '/' && originalUrl.pathname.substr(-1) !== '/') {
      path = ''
    }

    // create send stream，绑定流事件
    var stream = send(req, path, opts)

    // add directory handler，处理目录请求
    stream.on('directory', onDirectory)

    // add headers listener，处理响应头设置
    if (setHeaders) {
      stream.on('headers', setHeaders)
    }

    // add file listener for fallthrough
    if (fallthrough) {
      stream.on('file', function onFile () {
        // once file is determined, always forward error
        forwardError = true
      })
    }

    // forward errors
    stream.on('error', function error (err) {
      // 如果是服务器错误，或者请求路径不是文件路径，直接传递错误给下一个中间件
      // 客户端错误，跳过，让后续中间件处理
      if (forwardError || !(err.statusCode < 500)) {
        next(err)
        return
      }

      // 客户端错误，跳过，让后续中间件处理
      next()
    })

    // pipe
    stream.pipe(res)
  }
}

/**
 * Collapse all leading slashes into a single slash
 * @private
 */
function collapseLeadingSlashes (str) {
  for (var i = 0; i < str.length; i++) {
    if (str.charCodeAt(i) !== 0x2f /* / */) {
      break
    }
  }

  return i > 1
    ? '/' + str.substr(i)
    : str
}

/**
 * Create a minimal HTML document.
 *
 * @param {string} title
 * @param {string} body
 * @private
 */

function createHtmlDocument (title, body) {
  return '<!DOCTYPE html>\n' +
    '<html lang="en">\n' +
    '<head>\n' +
    '<meta charset="utf-8">\n' +
    '<title>' + title + '</title>\n' +
    '</head>\n' +
    '<body>\n' +
    '<pre>' + body + '</pre>\n' +
    '</body>\n' +
    '</html>\n'
}

/**
 * Create a directory listener that just 404s.
 * @private
 */

function createNotFoundDirectoryListener () {
  return function notFound () {
    this.error(404)
  }
}

/**
 * Create a directory listener that performs a redirect.
 * @private
 */

function createRedirectDirectoryListener () {
  return function redirect (res) {
    // 如果请求路径是目录，自动重定向到带尾斜杠的 URL
    if (this.hasTrailingSlash()) {
      this.error(404) // 返回 404 错误，因为目录不允许直接访问
      return
    }

    // get original URL
    var originalUrl = parseUrl.original(this.req)

    // append trailing slash
    originalUrl.path = null
    originalUrl.pathname = collapseLeadingSlashes(originalUrl.pathname + '/')

    // reformat the URL
    var loc = encodeUrl(url.format(originalUrl))

    // 生成 HTML 响应体，包含重定向信息
    // escapeHtml 防止 XSS 攻击
    var doc = createHtmlDocument('Redirecting', 'Redirecting to ' + escapeHtml(loc))

    // send redirect response
    res.statusCode = 301
    res.setHeader('Content-Type', 'text/html; charset=UTF-8')
    res.setHeader('Content-Length', Buffer.byteLength(doc))
    // 不允许执行任何脚本
    res.setHeader('Content-Security-Policy', "default-src 'none'")
    // 防止浏览器将 HTML 响应嗅探为其他类型执行
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Location', loc)
    res.end(doc)
  }
}
